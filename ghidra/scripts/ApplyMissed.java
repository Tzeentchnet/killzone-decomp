// ApplyMissed.java: create the functions that Ghidra's analysis did not find, with their names and comments.
// Reads lines "0x<addr> func <name> hand <comment>" (ghidra/missed_SCUS.txt). Existing functions only get the name.
// args: <missed_SCUS.txt>
//@category Killzone
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import java.nio.file.Files;
import java.nio.file.Paths;

public class ApplyMissed extends GhidraScript {
    @Override
    public void run() throws Exception {
        int made = 0, named = 0, failed = 0;
        for (String line : Files.readAllLines(Paths.get(getScriptArgs()[0]))) {
            String[] f = line.split(" ", 5);
            if (f.length < 5 || !f[1].equals("func")) continue;
            Address a = toAddr(Long.decode(f[0]));
            Function fn = getFunctionAt(a);
            if (fn == null) {
                if (getInstructionAt(a) == null) disassemble(a);
                fn = createFunction(a, f[2]);
                if (fn == null) { failed++; println("no function at " + f[0] + " " + f[2]); continue; }
                made++;
            }
            fn.setName(f[2], SourceType.USER_DEFINED);
            fn.setComment(f[4]);
            named++;
        }
        println("ApplyMissed: " + made + " functions made, " + named + " named, " + failed + " failed");
    }
}
