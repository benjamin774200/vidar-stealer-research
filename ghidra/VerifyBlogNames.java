//@category Blog
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
public class VerifyBlogNames extends GhidraScript {
  public void run() throws Exception {
    String[] probe = getScriptArgs();
    int s = 0, step = 0, fun = 0;
    for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
      String n = f.getName();
      if (n.startsWith("s_")) s++; else if (n.startsWith("FUN_")) fun++; else step++;
    }
    println("VERIFY s_=" + s + " named=" + step + " FUN_=" + fun);
    for (String a : new String[]{"14db6a3b8","14db5cee0","14db99a40","14db8f718","14dbbc5fc","1a0001ef4","1a0035c5c"}) {
      Function f = getFunctionAt(toAddr(Long.parseUnsignedLong(a, 16)));
      if (f != null) println("VERIFY 0x" + a + " = " + f.getName() + " | " + (f.getComment() == null ? "" : f.getComment().replace("\n"," ").substring(0, Math.min(70, f.getComment().length()))));
    }
  }
}
