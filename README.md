# sbpipe — Linux Character Device Driver (Pipe-like)

## Build (WSL Ubuntu 24.04, kernel 7.0.14 x86_64)
```bash
make -C ~/linux-7.0.14 M="$PWD" modules
gcc -O2 -Wall -Wextra -Werror -pthread -o test_sbpipe test_sbpipe.c
```

## Run tests (QEMU guest, 2 vCPU, Linux 7.0.14)
```bash
sudo ./run_tests.sh ./sbpipe.ko 62
```
Exit code 0 khi toan bo test case (TC01-TC14) va kiem tra dmesg deu dat.
Log dmesg nguyen ban luu tai /tmp/sbpipe_logs/sbpipe_dmesg_delta.log va /tmp/sbpipe_logs/sbpipe_dmesg_full.log.

## Reproduce concurrency bug (intentionally removed locks)
```bash
sudo ./run_tests.sh ./sbpipe_buggy.ko 10
```
