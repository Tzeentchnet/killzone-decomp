# Killzone (PlayStation 2, Guerrilla Games / SCE, 2004) reverse-engineering notes and symbols

Hand-named function map, review inputs and tools for **Killzone**, PlayStation 2 main program `SCUS_974.02`
(MIPS R5900 "Emotion Engine", ee-gcc), and a description of its engine.

- 16,608 functions found by Ghidra 12.1.4, and 16,544 of them hand-named; 3,475 names are still marked `provisional`;
- 4,538 more functions that Ghidra did not find, with names for all but 214;
- 577 classes, 1,387 fields and the script methods, with the engine's own names;
- how the renderer works, checked against the running game ([ENGINE.md](ENGINE.md)).

Game: first-person shooter; levels streamed from FILES.DAT packs; four relocatable overlays (BLGFX, NETWORK, ONLINE, DNASMC .REL, not yet covered); Logitech USB keyboard/mouse/headset drivers on the IOP.

Same method as [pandemonium-decomp](https://github.com/indieindie7/pandemonium-decomp) and
[ducatiworld-decomp](https://github.com/indieindie7/ducatiworld-decomp): a hinted, trimmed decompile is cut into slices,
each slice is named from its code and strings (prompt in `ghidra/naming/prompt_r1.txt`), names are deduplicated
across slices and applied as USER_DEFINED labels, then every provisional name is re-read with up to three callers
(prompt in `ghidra/review/`). Non-commercial, done for study and preservation.

**No game data is included**: no disc image, no ELF, no overlays, no unpacked data, no decompiled C,
no game text, no Ghidra database. You need your own copy of the game to use any of this.

## What is here

| Path | Content |
|---|---|
| `ENGINE.md` | how the engine works: classes, loading, a frame, meshes, materials, light, effects |
| `NOTES.md` | ELF layout, Ghidra setup, the naming rounds and their evidence, what comes next |
| `ghidra/hand_SCUS.txt` | hand names: `0x<addr> func <name> hand <comment>` (apply with ApplyNames.java from the Scorcher / AMOK repos, hand mode) |
| `ghidra/missed_SCUS.txt` | the same for functions that Ghidra did not find (apply with `ApplyMissed.java`) |
| `ghidra/classes_SCUS.tsv`, `fields_SCUS.tsv`, `virtuals_SCUS.tsv` | the engine's classes, their fields and their virtual functions (from `tools/classtable.py`) |
| `ghidra/data_SCUS.tsv`, `structs_SCUS.tsv` | global variables and vtables; offsets in structures |
| `ghidra/vuprograms_SCUS.tsv` | the pieces of VU1 microcode, with the engine's own names (from `tools/vuprograms.py`) |
| `ghidra/regions_SCUS.tsv` | 69 functions and variables with their addresses in both PAL versions |
| `ghidra/methods_SCUS.tsv` | the engine's own script method names: function, class, method, registering function (from `tools/scriptbinds.py`) |
| `ghidra/funcinfo_SCUS.tsv` | per-function export: `F` address name source size, `C` callees (string rows removed) |
| `ghidra/naming/prompt_r1.txt`, `ghidra/review/` | the round-1 naming prompt and the provisional-review prompt |
| `ghidra/scripts/` | `CsDumpAll.java` (decompile dump with headers), `SeedMipsBlocks.java`, `ApplyMissed.java` (creates the missed functions), `DecompileAt.java` (decompiles single functions in seconds) |
| `tools/` | `elfinfo.py`, `fihints.py` + `injecthints.py` (size/callee/string hints into the dump), `trimdump.py`, `slice.py`, `dedupnames.py`, `provctx.py` (review contexts with callers), `srprovapply.py` (apply review verdicts), `pubfuncinfo.py`, `scriptbinds.py` (script methods from the ELF), `classtable.py`, `vuprograms.py`, `r5900patch.py` (a copy of the ELF that Ghidra can decompile), `syncfuncinfo.py` (names of the hand file into funcinfo) |

## Licence

Notes, names and tools: MIT (see `LICENSE`). Killzone belongs to its rights holders; nothing from the
game is distributed here.
