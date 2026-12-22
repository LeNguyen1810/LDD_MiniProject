#include <linux/module.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/wait.h>
#include <linux/poll.h>
#include <linux/errno.h>

#define DRIVER_NAME          "sbpipe"
#define DEVICE_COUNT         2
#define ATOMIC_WRITE         64
#define SBPIPE_MAX_CAPACITY  (64U * 1024U * 1024U)

static unsigned int capacity = 4096;
module_param(capacity, uint, 0444);
MODULE_PARM_DESC(capacity, "Ring buffer capacity per device (64..67108864 bytes)");

struct sbpipe_device {
	struct cdev cdev;
	unsigned char *buffer;

	size_t head;
	size_t tail;
	size_t count;

	unsigned int writers;

	/* Lock order: read_lock -> lock. Never sleep in wait_event while holding either. */
	struct mutex lock;
	struct mutex read_lock;
	wait_queue_head_t readq;
	wait_queue_head_t writeq;

	dev_t devt;
};

static dev_t sbpipe_devt;
static struct class *sbpipe_class;
static struct sbpipe_device devices[DEVICE_COUNT];

static inline size_t sbpipe_free(const struct sbpipe_device *dev)
{
	return (size_t)capacity - dev->count;
}

static void ring_copy_in(struct sbpipe_device *dev,
			 const unsigned char *src, size_t len)
{
	size_t first = min(len, (size_t)capacity - dev->head);

	memcpy(dev->buffer + dev->head, src, first);
	if (len > first)
		memcpy(dev->buffer, src + first, len - first);

	dev->head = (dev->head + len) % capacity;
	WRITE_ONCE(dev->count, dev->count + len);
}

static void ring_copy_out(const struct sbpipe_device *dev,
			  unsigned char *dst, size_t len)
{
	size_t first = min(len, (size_t)capacity - dev->tail);

	memcpy(dst, dev->buffer + dev->tail, first);
	if (len > first)
		memcpy(dst + first, dev->buffer, len - first);
}

static void ring_consume(struct sbpipe_device *dev, size_t len)
{
	dev->tail = (dev->tail + len) % capacity;
	WRITE_ONCE(dev->count, dev->count - len);
}

static int sbpipe_open(struct inode *inode, struct file *file)
{
	struct sbpipe_device *dev;
	int ret;

	dev = container_of(inode->i_cdev, struct sbpipe_device, cdev);
	file->private_data = dev;

	ret = stream_open(inode, file);
	if (ret)
		return ret;

	if (file->f_mode & FMODE_WRITE) {
		mutex_lock(&dev->lock);
		WRITE_ONCE(dev->writers, dev->writers + 1);
		mutex_unlock(&dev->lock);
	}

	return 0;
}

static int sbpipe_release(struct inode *inode, struct file *file)
{
	struct sbpipe_device *dev = file->private_data;
	bool wake_readers = false;

	if (file->f_mode & FMODE_WRITE) {
		mutex_lock(&dev->lock);
		WRITE_ONCE(dev->writers, dev->writers - 1);
		wake_readers = (dev->writers == 0);
		mutex_unlock(&dev->lock);

		if (wake_readers) {
			smp_mb();
			wake_up_interruptible_all(&dev->readq);
		}
	}

	return 0;
}

static ssize_t sbpipe_read(struct file *file,
			   char __user *user_buf,
			   size_t count, loff_t *ppos)
{
	struct sbpipe_device *dev = file->private_data;
	unsigned char *tmp;
	size_t n;
	int ret;

	if (!count)
		return 0;

	for (;;) {
		if (file->f_flags & O_NONBLOCK) {
			if (!mutex_trylock(&dev->read_lock))
				return -EAGAIN;
		} else {
			ret = mutex_lock_interruptible(&dev->read_lock);
			if (ret)
				return -ERESTARTSYS;
		}

		mutex_lock(&dev->lock);
		if (dev->count > 0) {
			n = min(count, dev->count);
			mutex_unlock(&dev->lock);
			break;
		}

		if (dev->writers == 0) {
			mutex_unlock(&dev->lock);
			mutex_unlock(&dev->read_lock);
			return 0;
		}

		mutex_unlock(&dev->lock);
		mutex_unlock(&dev->read_lock);

		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;

		ret = wait_event_interruptible(dev->readq,
				READ_ONCE(dev->count) > 0 ||
				READ_ONCE(dev->writers) == 0);
		if (ret)
			return -ERESTARTSYS;
	}

	/*
	 * read_lock is held while dev->lock is released: no other reader can
	 * consume bytes or move dev->tail, and dev->count can only grow.
	 * Writers do not need read_lock and stay unblocked.
	 */
	tmp = kvmalloc(n, GFP_KERNEL);
	if (!tmp) {
		mutex_unlock(&dev->read_lock);
		return -ENOMEM;
	}

	mutex_lock(&dev->lock);
	ring_copy_out(dev, tmp, n);
	mutex_unlock(&dev->lock);

	if (copy_to_user(user_buf, tmp, n)) {
		kvfree(tmp);
		mutex_unlock(&dev->read_lock);
		return -EFAULT;
	}

	mutex_lock(&dev->lock);
	ring_consume(dev, n);
	mutex_unlock(&dev->lock);

	smp_mb();
	wake_up_interruptible_all(&dev->writeq);

	kvfree(tmp);
	mutex_unlock(&dev->read_lock);
	return (ssize_t)n;
}

static ssize_t sbpipe_write(struct file *file,
			    const char __user *user_buf,
			    size_t count, loff_t *ppos)
{
	struct sbpipe_device *dev = file->private_data;
	unsigned char *tmp;
	size_t total, n;
	bool atomic_write;
	ssize_t ret;
	int wret;

	if (!count)
		return 0;

	atomic_write = (count <= ATOMIC_WRITE);
	total = min(count, (size_t)capacity);

	tmp = kvmalloc(total, GFP_KERNEL);
	if (!tmp)
		return -ENOMEM;

	if (copy_from_user(tmp, user_buf, total)) {
		kvfree(tmp);
		return -EFAULT;
	}

	for (;;) {
		mutex_lock(&dev->lock);

		if ((atomic_write && sbpipe_free(dev) >= total) ||
		    (!atomic_write && sbpipe_free(dev) > 0)) {
			n = atomic_write ? total : min(total, sbpipe_free(dev));
			ring_copy_in(dev, tmp, n);
			mutex_unlock(&dev->lock);

			smp_mb();
			wake_up_interruptible_all(&dev->readq);
			ret = (ssize_t)n;
			break;
		}

		mutex_unlock(&dev->lock);

		if (file->f_flags & O_NONBLOCK) {
			ret = -EAGAIN;
			break;
		}

		if (atomic_write) {
			wret = wait_event_interruptible(dev->writeq,
					READ_ONCE(dev->count) <= (size_t)capacity - total);
		} else {
			wret = wait_event_interruptible(dev->writeq,
					READ_ONCE(dev->count) < (size_t)capacity);
		}

		if (wret) {
			ret = -ERESTARTSYS;
			break;
		}
	}

	kvfree(tmp);
	return ret;
}

static __poll_t sbpipe_poll(struct file *file, poll_table *wait)
{
	struct sbpipe_device *dev = file->private_data;
	__poll_t mask = 0;
	size_t count;
	unsigned int writers;

	poll_wait(file, &dev->readq, wait);
	poll_wait(file, &dev->writeq, wait);

	count = READ_ONCE(dev->count);
	smp_rmb();
	writers = READ_ONCE(dev->writers);

	if (count > 0)
		mask |= EPOLLIN | EPOLLRDNORM;

	if (count < capacity)
		mask |= EPOLLOUT | EPOLLWRNORM;

	if (count == 0 && writers == 0)
		mask |= EPOLLHUP;

	return mask;
}

static loff_t sbpipe_llseek(struct file *file, loff_t offset, int whence)
{
	return -ESPIPE;
}

static const struct file_operations sbpipe_fops = {
	.owner   = THIS_MODULE,
	.open    = sbpipe_open,
	.release = sbpipe_release,
	.read    = sbpipe_read,
	.write   = sbpipe_write,
	.poll    = sbpipe_poll,
	.llseek  = sbpipe_llseek,
};

static int __init sbpipe_init(void)
{
	struct device *d;
	int ret;
	int i;

	if (capacity < ATOMIC_WRITE || capacity > SBPIPE_MAX_CAPACITY) {
		pr_err(DRIVER_NAME ": capacity must be in [%d, %u]\n",
		       ATOMIC_WRITE, SBPIPE_MAX_CAPACITY);
		return -EINVAL;
	}

	ret = alloc_chrdev_region(&sbpipe_devt, 0, DEVICE_COUNT, DRIVER_NAME);
	if (ret)
		return ret;

	sbpipe_class = class_create(DRIVER_NAME);
	if (IS_ERR(sbpipe_class)) {
		ret = PTR_ERR(sbpipe_class);
		goto err_region;
	}

	for (i = 0; i < DEVICE_COUNT; i++) {
		struct sbpipe_device *dev = &devices[i];

		dev->buffer = kvmalloc(capacity, GFP_KERNEL);
		if (!dev->buffer) {
			ret = -ENOMEM;
			goto err_devices;
		}

		dev->head = 0;
		dev->tail = 0;
		dev->count = 0;
		dev->writers = 0;

		mutex_init(&dev->lock);
		mutex_init(&dev->read_lock);
		init_waitqueue_head(&dev->readq);
		init_waitqueue_head(&dev->writeq);

		dev->devt = MKDEV(MAJOR(sbpipe_devt),
				  MINOR(sbpipe_devt) + i);

		cdev_init(&dev->cdev, &sbpipe_fops);
		dev->cdev.owner = THIS_MODULE;

		ret = cdev_add(&dev->cdev, dev->devt, 1);
		if (ret) {
			kvfree(dev->buffer);
			dev->buffer = NULL;
			goto err_devices;
		}

		d = device_create(sbpipe_class, NULL, dev->devt, NULL,
				  "sbpipe%d", i);
		if (IS_ERR(d)) {
			ret = PTR_ERR(d);
			cdev_del(&dev->cdev);
			kvfree(dev->buffer);
			dev->buffer = NULL;
			goto err_devices;
		}

		pr_info(DRIVER_NAME ": created /dev/sbpipe%d\n", i);
	}

	pr_info(DRIVER_NAME ": loaded, major=%d capacity=%u\n",
		MAJOR(sbpipe_devt), capacity);
	return 0;

err_devices:
	while (--i >= 0) {
		device_destroy(sbpipe_class, devices[i].devt);
		cdev_del(&devices[i].cdev);
		kvfree(devices[i].buffer);
		devices[i].buffer = NULL;
	}
	class_destroy(sbpipe_class);

err_region:
	unregister_chrdev_region(sbpipe_devt, DEVICE_COUNT);
	return ret;
}

static void __exit sbpipe_exit(void)
{
	int i;

	for (i = 0; i < DEVICE_COUNT; i++) {
		device_destroy(sbpipe_class, devices[i].devt);
		cdev_del(&devices[i].cdev);
		kvfree(devices[i].buffer);
		devices[i].buffer = NULL;
	}

	class_destroy(sbpipe_class);
	unregister_chrdev_region(sbpipe_devt, DEVICE_COUNT);
	pr_info(DRIVER_NAME ": unloaded\n");
}

module_init(sbpipe_init);
module_exit(sbpipe_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Le Nguyen (UET - 23020852)");
MODULE_DESCRIPTION("Two independent concurrent stream pipe devices");
MODULE_VERSION("1.1");
