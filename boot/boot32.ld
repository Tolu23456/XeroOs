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

    /* The 64-bit payload stays contiguous with stage 1; the stub copies it to
     * 1 MiB at runtime. QEMU's multiboot loader does not tolerate holes. */
    .payload : ALIGN(16)
    {
        KEEP(*(.payload))
    } :boot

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
