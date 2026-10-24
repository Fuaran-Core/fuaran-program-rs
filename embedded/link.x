/* The UNO R4 WiFi's RA4M1 (Cortex-M4F): 256 KB flash, of which the first 16 KB hold the board's
   bootloader, and 32 KB SRAM. The stack starts at the top of SRAM and grows down. */
MEMORY
{
  FLASH : ORIGIN = 0x00004000, LENGTH = 240K
  RAM : ORIGIN = 0x20000000, LENGTH = 32K
}

ENTRY(Reset);

_stack_start = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS
{
  .vector_table ORIGIN(FLASH) :
  {
    LONG(_stack_start);
    KEEP(*(.vector_table.reset_vector));
  } > FLASH

  .text : { *(.text .text.*); } > FLASH

  .rodata : ALIGN(4) { *(.rodata .rodata.*); . = ALIGN(4); } > FLASH

  .data : ALIGN(4)
  {
    _sdata = .;
    *(.data .data.*);
    . = ALIGN(4);
    _edata = .;
  } > RAM AT > FLASH

  _sidata = LOADADDR(.data);

  .bss (NOLOAD) : ALIGN(4)
  {
    _sbss = .;
    *(.bss .bss.*);
    . = ALIGN(4);
    _ebss = .;
  } > RAM

  /DISCARD/ : { *(.ARM.exidx .ARM.exidx.* .ARM.extab.*); }
}
