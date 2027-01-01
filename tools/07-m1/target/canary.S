// Diskless ARM64 guest only. Write a marker to stdout, then power off.
.global _start
_start:
    mov x0, #1
    adr x1, marker
    mov x2, #(end-marker)
    mov x8, #64
    svc #0
    ldr w0, =0xfee1dead
    ldr w1, =0x28121969
    ldr w2, =0x4321fedc
    mov x3, #0
    mov x8, #142
    svc #0
    brk #0
marker:
    .ascii "VXTEST external init executed\n"
end:
