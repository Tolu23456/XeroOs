ENTRY(_start)

/* The kernel is linked in the top 2 GiB. The 32-bit stub maps physical 1 MiB
 * there and the 64-bit entry jumps from its physical alias to this address. */
KERNEL_BASE = 0xFFFFFFFF80000000;

SECTIONS
{
    . = KERNEL_BASE + 1M;

    /* The flat payload starts here; the 32-bit stub jumps to physical 0x100000. */
    .entry : ALIGN(16)
    {
        KEEP(*(.entry))
    }

    .text : ALIGN(4K)
    {
        *(.text .text.*)
    }

    .rodata : ALIGN(4K)
    {
        *(.rodata .rodata.*)
    }

    .data : ALIGN(4K)
    {
        *(.data .data.*)
        *(.got .got.*)
    }

    .bss : ALIGN(4K)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        __bss_end = .;
    }

    /DISCARD/ :
    {
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.comment)
        *(.note .note.*)
    }
}
