// Start or continue an isolated function decompilation from its last durable rule boundary.
// @category Decompiler
import java.nio.file.Path;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;
import ghidra.program.database.ProgramDB;

public class RecoverHostedFunction extends GhidraScript {
	private static final String USAGE =
		"RecoverHostedFunction.java SESSION ENTRY BUDGET step|run|step-durable|run-durable NODE RUNNER MODULE [rules|work|removal]";

	@Override
	public void run() throws Exception {
		String[] arguments = getScriptArgs();
		if (arguments.length != 7 && arguments.length != 8) {
			throw new IllegalArgumentException(USAGE);
		}
		Path job = Path.of(arguments[0]).toAbsolutePath().normalize();
		String entry = arguments[1];
		int budget = Integer.parseInt(arguments[2]);
		boolean durable = arguments[3].endsWith("-durable");
		String action = durable ? arguments[3].substring(0, arguments[3].length() - 8) : arguments[3];
		boolean once = action.equals("step");
		if (budget < 1 || (!once && !action.equals("run"))) {
			throw new IllegalArgumentException(USAGE);
		}
		var mode = switch (arguments.length == 7 ? (durable ? "work" : "rules") : arguments[7]) {
			case "rules" -> HostedDecompilerSession.CutMode.SETTLED_RULES;
			case "work" -> HostedDecompilerSession.CutMode.NATIVE_WORK_UNITS;
			case "removal" -> HostedDecompilerSession.CutMode.INSIDE_EARLY_REMOVAL;
			default -> throw new IllegalArgumentException(USAGE);
		};
		if (durable && mode != HostedDecompilerSession.CutMode.NATIVE_WORK_UNITS) {
			throw new IllegalArgumentException("Durable incremental recovery uses the work budget");
		}
		var worker = new HostedDecompilerSession.Worker(Path.of(arguments[4]),
			Path.of(arguments[5]), Path.of(arguments[6]), mode);
		Object owner = new Object();
		var saved = (ProgramDB) currentProgram.getDomainFile().getReadOnlyDomainObject(owner,
			DomainFile.DEFAULT_VERSION, monitor);
		try {
			DurableHostedFunction.run(saved, job, entry, worker, budget, durable, once,
				monitor, this::println, this::printerr);
		}
		finally {
			saved.release(owner);
		}
	}
}
