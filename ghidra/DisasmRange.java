// Print the disassembly of address ranges: args = out_file start1 end1 [start2 end2 ...]
//@category Blog
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Instruction;

import java.io.FileWriter;
import java.io.PrintWriter;

public class DisasmRange extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        try (PrintWriter w = new PrintWriter(new FileWriter(a[0]))) {
            for (int i = 1; i + 1 < a.length; i += 2) {
                Address s = toAddr(Long.parseUnsignedLong(a[i], 16));
                Address e = toAddr(Long.parseUnsignedLong(a[i + 1], 16));
                AddressSet set = new AddressSet(s, e);
                new DisassembleCommand(set, set, true).applyTo(currentProgram, monitor);
                w.println("== " + s + " .. " + e);
                Instruction ins = getInstructionAt(s);
                if (ins == null) ins = getInstructionAfter(s);
                while (ins != null && ins.getAddress().compareTo(e) <= 0) {
                    StringBuilder hex = new StringBuilder();
                    for (byte b : ins.getBytes()) hex.append(String.format("%02x", b));
                    w.println(ins.getAddress() + "  " + String.format("%-24s", hex) + ins);
                    ins = ins.getNext();
                }
            }
        }
    }
}
