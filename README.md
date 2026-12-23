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
Exit code 0 khi toàn bộ test case (TC01–TC14) và kiểm tra `dmesg` đều đạt.
Log `dmesg` gốc được script lưu tại `/tmp/sbpipe_logs/sbpipe_dmesg_delta.log` và `/tmp/sbpipe_logs/sbpipe_dmesg_full.log`.

## Reproduce concurrency bug (intentionally removed locks)
```bash
mkdir -p ../sbpipe_buggy
cp sbpipe.c Makefile ../sbpipe_buggy/
patch ../sbpipe_buggy/sbpipe.c < sbpipe_buggy.patch
make -C ~/linux-7.0.14 M="$(realpath ../sbpipe_buggy)" modules
# Copy ../sbpipe_buggy/sbpipe.ko sang QEMU guest, sau đó chạy:
sudo ./run_tests.sh ./sbpipe_buggy.ko 10
```

## Saved logs (`logs/`)
- `logs/build.log`: log biên dịch `sbpipe.ko` (0 warning)
- `logs/sbpipe_final_test.log`: log chạy `run_tests.sh` 62s trên QEMU guest (`FAIL=0`)
- `logs/dmesg_clean_delta.log`, `logs/dmesg_clean_full.log`: log `dmesg` nguyên bản
- `logs/sbpipe_buggy_test.log`: log tái hiện lỗi đồng thời trên `sbpipe_buggy.ko` (`FAIL=1`)
