obj-m += sbpipe.o

KDIR ?= $(HOME)/linux-7.0.14
PWD := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
