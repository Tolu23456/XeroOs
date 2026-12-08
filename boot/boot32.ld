ENTRY(_start)

PHDRS
{
    boot PT_LOAD FILEHDR PHDRS;
    bss  PT_LOAD;
}

SECTIONS
{
    /* Start just past the ELF + program headers so the multiboot magic is
     * near the beginning of the file (QEMU only scans a short prefix). */
    . = 0x10000 + SIZEOF_HEADERS;

    .boot : ALIGN(4)
    {
        KEEP(*(.boot))
    } :boot

    .text : ALIGN(16)
    {
        *(.text .text.*)
    } :boot

    .rodata : ALIGN(16)
    {
        *(.rodata .rodata.*)
    } :boot

    .data : ALIGN(16)
    {
        *(.data .data.*)
    } :boot

    /* Stage-1 stack and page tables. They sit in low conventional memory and
     * must stay clear of the VGA window at 0xA0000. */
    .bss : ALIGN(4K)
    {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        __bss_end = .;
    } :bss

    /DISCARD/ :
    {
        *(.eh_frame)
        *(.eh_frame_hdr)
        *(.comment)
        *(.note .note.*)
    }
}
