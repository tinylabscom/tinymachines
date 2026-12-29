// Diagnostic PID 1: request Linux power-off; exit with an error if it returns.
.global _start
_start:
    movz x0, #0xdead
    movk x0, #0xfee1, lsl #16
    movz x1, #0x1969
    movk x1, #0x2812, lsl #16
    movz x2, #0xfedc
    movk x2, #0x4321, lsl #16
    mov x3, xzr
    mov x8, #142
    svc #0
    mov x0, #125
    mov x8, #93
    svc #0
