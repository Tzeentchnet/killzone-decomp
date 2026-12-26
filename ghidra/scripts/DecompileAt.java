// DecompileAt: decompiles the functions at given addresses, also where the analysis made none (it creates them), with the
// names of hand_SCUS.txt for the functions they call. Needs no analysis, so a call of analyzeHeadless with -import of the
// ELF from tools/r5900patch.py, -processor MIPS:LE:64:64-32addr -cspec o32 -noanalysis takes a few seconds.
// Args: <out.c> <hand_SCUS.txt> <0xaddress>...        The output is game code: keep it local.
// @category Killzone
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

public class DecompileAt extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        Map<Long, String> names = new HashMap<>();
        for (String line : Files.readAllLines(Paths.get(args[1]), StandardCharsets.UTF_8)) {
            String[] p = line.split("\\s+");
            if (p.length > 2 && p[0].startsWith("0x")) names.put(Long.decode(p[0]), p[2]);
        }
        List<Function> functions = new ArrayList<>();
        for (int i = 2; i < args.length; i++) {
            Address a = toAddr(Long.decode(args[i]));
            new DisassembleCommand(a, null, true).applyTo(currentProgram);
            if (getFunctionAt(a) == null) new CreateFunctionCmd(a).applyTo(currentProgram);
            if (getFunctionAt(a) == null) printerr("no function at " + a);
            else functions.add(getFunctionAt(a));
        }
        for (Function f : functions) {
            rename(f, names);
            for (Function called : f.getCalledFunctions(monitor)) rename(called, names);
        }
        DecompInterface decompiler = new DecompInterface();
        DecompileOptions options = new DecompileOptions();
        options.setMaxInstructions(200000);
        decompiler.setOptions(options);
        decompiler.openProgram(currentProgram);
        try (PrintWriter out = new PrintWriter(args[0], StandardCharsets.UTF_8)) {
            for (Function f : functions) {
                DecompileResults r = decompiler.decompileFunction(f, 120, monitor);
                out.println("//// " + f.getEntryPoint() + " " + f.getName());
                out.println(r.decompileCompleted() ? r.getDecompiledFunction().getC() : "// failed: " + r.getErrorMessage());
            }
        }
    }

    private void rename(Function f, Map<Long, String> names) throws Exception {
        String name = names.get(f.getEntryPoint().getOffset());
        if (name != null) f.setName(name, SourceType.USER_DEFINED);
    }
}
