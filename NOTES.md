# Killzone (PS2, Guerrilla 2004) decomp notes (names + notes only; no game data)

## Disc and ELF (2026-10-18)
- NTSC US disc (SCUS-97402), 4,624,285,696 bytes. SYSTEM.CNF: BOOT2 = cdrom0:\SCUS_974.02;1, VER 1.00.
- SCUS_974.02 (4,311,692 B): ELF32 LE MIPS, entry 0x00146f30, one PT_LOAD vaddr 0x00140000 filesz 0x41a674 memsz 0x4513f8. Sections: .text 0x00140000 size 0x3d3340 (file offset 0x1000), .data 0x00513380 (0x295d0), .rodata 0x0053c980 (0x1c5e0), .sdata 0x00558f80, .sbss 0x0055a680, .bss 0x0055b500 (0x35ef8), .data.spad_used 0x70003a00 (scratchpad), two .DVP.overlay VU sections.
- LOADER.ELF: entry 0x00100be8, .text 0x00100000 size 0x6ded8 (boot loader). MODULES: BLGFX.REL 346 KB, DNASMC.REL 657 KB, NETWORK.REL 1.28 MB, ONLINE.REL 5.8 MB (relocatable overlays, later). IOP: standard Sony IRX + LGAUD / LGKBM (Logitech) + P*_R.IRX (Guerrilla IOP drivers: file, input, sound). FILES.DAT..FILES04.DAT = asset packs (4.6 GB).
- `tools/elfinfo.py <elf>` prints the headers and sections.

## Ghidra (12.1.4)
- Imported with the ElfLoader as MIPS:LE:64:default (no R5900 variant): 378 analysis WARN/ERROR lines, mostly "Pcode error ... does not contain referenced instruction" = EE MMI / VU0 macro ops; expected, left alone. Such functions are named as vector math / DMA packet builders from context.
- 16,608 functions after analysis; ExportFuncInfo gives the funcinfo table (F / C / S rows; S rows are not published).

## Naming round 1 (2026-10-18)
- CsDumpAll decompile dump (16,548 functions, 15.3 MB) -> `fihints.py` + `injecthints.py` (size, callee count, strings as a hint line per function) -> `trimdump.py` (bodies cut to 45 head + 8 tail lines) -> `slice.py 32` (411-653 functions per slice).
- One naming agent per slice with `ghidra/naming/prompt_r1.txt`. Rule at the end of the prompt: every function is named by reading its code, never by a script or by shape. Per-slice check: line count equals the function count of the slice and every line matches `0x<8 hex> func <name> hand <comment>`.
- `dedupnames.py` made names unique across slices (98 cross-slice duplicates got _2.. suffixes) and confirmed every FUN_ address is covered (0 missing, no gap pass needed).
- ApplyNames (hand mode, USER_DEFINED): 16,544 named; export `ghidra/funcinfo_SCUS.tsv`: 16,608 functions, 0 FUN_, 4,798 provisional.

## Names with outside evidence (2026-12-23)
789 names in `ghidra/hand_SCUS.txt` replaced (232 of them were provisional); the old name is kept in the comment as "(was X)", and the comment starts with the kind of evidence. No line was added or removed and names are still unique.
- **Script methods (426).** Every reflected class registers its methods through 0x00182b48: a2 = method name, a3 = 8-byte member pointer `{s16 this delta, s16 vtable index, u32 function}`. `tools/scriptbinds.py <SCUS_974.02>` reads these calls from the ELF; the result is `ghidra/methods_SCUS.tsv` (691 registrations, 686 functions). These are the engine's own names. 246 of the functions have no entry in `hand_SCUS.txt` (Ghidra did not make a function there, nothing calls them directly); the table has their addresses.
- **Registering functions (13).** Renamed to `<Class>_RegisterMethods` only where the old name did not already give the class.
- **SDK (304).** Signature matches from the PS2Recomp analyzer (libkernel, libmc, libmpeg, libipu, libpad, newlib, libgcc). Left out: functions under 32 bytes and signatures that matched twice. These are matches, not proof.
- **Syscall stubs (34).** Named from the number in the stub (`addiu v1, N; syscall; jr ra`). `_LoadExecPS2` and `_iWakeupThread` keep the underscore because libkernel wraps them.
- **Engine (12).** Renderer, movie, pad and timing functions whose behaviour was checked by hooking them in a running static recompilation of the game.
- `funcinfo_SCUS.tsv` kept the old names in this round; since 2026-12-26 it has the new ones.

## Classes, renderer and missed functions (2026-12-26)
The class system is now read from the program itself, and the renderer was studied to draw the same picture outside of the game.
`ENGINE.md` says how both work. 3,116 names in `ghidra/hand_SCUS.txt` changed, and provisional ones went from 4,566 to 3,475. As
before, the comment starts with the kind of evidence and ends with "(was X)", no line was added or removed, and all names are
unique.

| Comment starts with | New in `hand_SCUS.txt` | In `missed_SCUS.txt` | Meaning |
|---|---:|---:|---|
| checked by hooking it in the running game | 46 | 6 | Called or replaced in a static recompilation, and it does what the name says |
| read from its code | 138 | 76 | Read in the decompiler, often with a memory dump next to it |
| script method | 14 | 246 | The engine's own name; mostly from the round before |
| setter / getter of the property | 87 | 207 | Named after the field in `fields_SCUS.tsv`; the field name is the engine's own |
| factory of the class | 515 | 1 | From the class record |
| vtable | 750 | 3,196 | Class from the record, slot from its number. With a use that is not known: `<Class>_v<slot>`, 98 and 858 of them |
| property type | 1,467 | 591 | Functions of the 94 field types. `Prop<Type>_<Slot>` is our name; only the tags are the engine's |
| provisional: called at | - | 214 | Not read yet, called `sub_<address>` |

- **Tables.** `tools/classtable.py` writes classes, fields and virtual functions from the ELF and a memory dump. Code builds these
  records at start-up, so the ELF alone is not enough. Three dumps of different levels give the same tables. `tools/vuprograms.py`
  runs the code that fills the table of VU1 programs, and also disassembles them.
- **Missed functions.** Ghidra did not make functions where nothing it had disassembled calls them. `ghidra/missed_SCUS.txt` has
  4,538 of them: 4,260 that a vtable, class record or method pointer leads to, and 278 more that code calls. None of them is
  inside a function that Ghidra did find. `ghidra/scripts/ApplyMissed.java` creates them with their names and comments; run it
  after ApplyNames. Another 29 call targets are not in the list, because no function ends right before them. They need a look by
  hand.
- **R5900 instructions.** The decompiler stops at the first MMI or VU0 instruction, which is why so many functions had names like
  `mmi_...`. `tools/r5900patch.py` writes a copy of the ELF for reading only, with plain MIPS instructions in their place.
  `ghidra/scripts/DecompileAt.java` decompiles single functions of it in a few seconds, without an analysis.
- **`funcinfo_SCUS.tsv`** has the current names (`tools/syncfuncinfo.py`). Sizes and callees are still those of the first export,
  so missed functions are not in it.
- **Corrections worth knowing.** Functions in slot +0x88 of `Entity` were called Render, Save or PlayEffect; they ask for meshes
  and textures. Slot +0x6C adds render entries. `gfx_FatalHalt` sets the video mode, and `gfx_SetVideoMode` changes the size of
  the command buffers.

## Next
- The 214 `sub_` and 858 `_v` names in `missed_SCUS.txt`, and the 29 call targets that are not in it.
- Round 2: every provisional name re-read with its callers (`tools/provctx.py` builds the contexts, prompt `ghidra/review/prompt_r1_kz.txt`, verdict lines `<PROG> 0x<addr> <old> CONFIRM|RENAME|UNSURE <new> <reason>`, applied with `tools/srprovapply.py`), then re-apply and re-export.
- The four .REL overlays (BLGFX, NETWORK, ONLINE, DNASMC) and LOADER.ELF.
