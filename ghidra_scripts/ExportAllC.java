import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

public class ExportAllC extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String outDirPath = (args.length > 0 && !args[0].isEmpty()) ? args[0] : "./decompiled";
        String outFileName = (args.length > 1 && !args[1].isEmpty()) ? args[1] : "program_all.c";
        File outDir = new File(outDirPath);
        outDir.mkdirs();

        FunctionManager fm = currentProgram.getFunctionManager();
        int total = fm.getFunctionCount();
        println("Exporting " + total + " functions to " + outDirPath + "/" + outFileName + " ...");

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        int ok = 0, failed = 0;
        try (
            PrintWriter cOut = new PrintWriter(new FileWriter(new File(outDir, outFileName)));
            PrintWriter idxOut = new PrintWriter(new FileWriter(new File(outDir, "functions_index.txt")))
        ) {
            cOut.println("// Panasonic Lumix MN103S - Full Decompiled Program (" + currentProgram.getName() + ")");
            cOut.println("// Total functions: " + total);
            cOut.println();
            idxOut.println("# address\tsize\tname");

            int idx = 0;
            FunctionIterator it = fm.getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                idx++;
                if (idx % 250 == 0 || idx == total) {
                    int pct = total > 0 ? (int)((idx * 100L) / total) : 100;
                    println("[PROGRESS] " + idx + "/" + total + " (" + pct + "%)");
                }
                long size = f.getBody().getNumAddresses();
                idxOut.println("0x" + f.getEntryPoint().toString() + "\t" + size + "\t" + f.getName());

                DecompileResults res = decomp.decompileFunction(f, 15, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    cOut.println("// === " + f.getName() + " @ 0x" + f.getEntryPoint().toString() + " (size=" + size + ") ===");
                    cOut.println(res.getDecompiledFunction().getC());
                    ok++;
                } else {
                    cOut.println("// === FAILED: " + f.getName() + " @ 0x" + f.getEntryPoint().toString() + " ===");
                    failed++;
                }
            }
        }
        decomp.dispose();
        println("Done! Decompiled OK=" + ok + ", Failed=" + failed);
    }
}
