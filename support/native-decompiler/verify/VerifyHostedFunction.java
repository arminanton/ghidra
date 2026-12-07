// Exercise the durable hosted API against an ordinary saved ELF project.
import java.nio.file.*;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFile;

public class VerifyHostedFunction extends GhidraScript {
	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		String mode = args[0];
		var entry = currentProgram.getAddressFactory().getAddress(args[1]);
		var function = currentProgram.getFunctionManager().getFunctionAt(entry);
		if (function == null) {
			throw new IllegalArgumentException("Function not found: " + entry);
		}
		var output = Path.of(args[2]);
		var options = new DecompileOptions();
		options.grabFromProgram(currentProgram);
		DecompileResults results;
		if (mode.equals("direct")) {
			var decompiler = new DecompInterface();
			try {
				decompiler.setOptions(options);
				decompiler.toggleJumpLoads(true);
				if (!decompiler.openProgram(currentProgram)) {
					throw new IllegalStateException(decompiler.getLastMessage());
				}
				results = decompiler.decompileFunction(function, 120, monitor);
			}
			finally {
				decompiler.dispose();
			}
		}
		else if (mode.equals("hosted")) {
			var analysis = Path.of(args[3]);
			Object owner = new Object();
			var savedProgram = (ghidra.program.model.listing.Program)
				currentProgram.getDomainFile().getReadOnlyDomainObject(owner,
					DomainFile.DEFAULT_VERSION, monitor);
			try (var saved = DurableHostedFunction.openAnalysis(savedProgram, analysis,
				Path.of(args[4]), Path.of(args[5]), Path.of(args[6]), monitor)) {
				var savedFunction = savedProgram.getFunctionManager().getFunctionAt(entry);
				results = saved.decompile(savedFunction, options, analysis.resolve("job"), 4096, 240);
				writeOutput(output, results);
			}
			finally {
				savedProgram.release(owner);
			}
			return;
		}
		else {
			throw new IllegalArgumentException("Use direct or hosted");
		}
		writeOutput(output, results);
	}

	private static void writeOutput(Path output, DecompileResults results) throws Exception {
		if (!results.decompileCompleted() || results.getHighFunction() == null ||
			results.getDecompiledFunction() == null) {
			throw new IllegalStateException("Incomplete function: " + results.getErrorMessage());
		}
		Files.createDirectories(output);
		Files.writeString(output.resolve("output.c"), results.getDecompiledFunction().getC());
		HighFunctionStructure.write(results, output.resolve("HighFunction.json"));
	}
}
