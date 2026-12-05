// Decompile an immutable analyzed project into individually committed function outputs.
// @category Analysis
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;

import ghidra.app.decompiler.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;

public class CheckpointDecompile extends GhidraScript {
	private static void publish(Path file, String value) throws IOException {
		Path temp = Files.createTempFile(file.getParent(), ".pending-", ".tmp");
		try {
			Files.writeString(temp, value, StandardCharsets.UTF_8);
			try (var channel = java.nio.channels.FileChannel.open(temp, StandardOpenOption.WRITE)) {
				channel.force(true);
			}
			Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
			try (var directory = java.nio.channels.FileChannel.open(file.getParent(), StandardOpenOption.READ)) {
				directory.force(true);
			}
		}
		finally {
			Files.deleteIfExists(temp);
		}
	}

	private static String key(Function function) {
		var entry = function.getEntryPoint();
		return Integer.toHexString(entry.getAddressSpace().getSpaceID()) + "-" +
			Long.toUnsignedString(entry.getOffset(), 16);
	}

	public void run() throws Exception {
		String[] args = getScriptArgs();
		Path root = Path.of(args[0]);
		Path outputs = Files.createDirectories(root.resolve("functions"));
		Path errors = Files.createDirectories(root.resolve("errors"));
		Path history = Files.createDirectories(root.resolve("failure-history"));
		int timeout = Integer.parseInt(args[2]);
		var interrupted = new java.util.HashSet<>(Files.readAllLines(Path.of(args[3])));
		boolean keepGoing = args[1].equals("continue");
		DecompInterface decompiler = new DecompInterface();
		int total = 0, done = 0, failed = 0, processed = 0;
		for (var function : currentProgram.getFunctionManager().getFunctions(true)) {
			monitor.checkCancelled();
			total++;
			if (Files.isRegularFile(outputs.resolve(key(function) + ".c"))) {
				done++;
			}
		}
		publish(root.resolve("function-total"), Integer.toString(total));
		println("Function inventory: %d total, %d committed, %d pending".formatted(total, done, total - done));
		long start = System.nanoTime(), last = start;
		try {
			if (!decompiler.openProgram(currentProgram)) {
				throw new IOException(decompiler.getLastMessage());
			}
			for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
				monitor.checkCancelled();
				var entry = function.getEntryPoint();
				String key = key(function);
				Path output = outputs.resolve(key + ".c");
				if (Files.isRegularFile(output)) {
					Files.deleteIfExists(errors.resolve(key + ".txt"));
					continue;
				}
				Path error = errors.resolve(key + ".txt");
				if (interrupted.contains(key)) {
					failed++;
					continue;
				}
				StringBuilder active = new StringBuilder(key).append('\n')
					.append(function.getName()).append(" @ ").append(entry).append('\n');
				for (var range : function.getBody().getAddressRanges()) {
					active.append(range).append('\n');
				}
				publish(root.resolve("active-function"), active.toString());
				String code = null;
				String problem = null;
				try (var progress = new ghidra.app.util.importer.AnalysisProgressMonitor(
						"Decompile " + entry, monitor)) {
					var result = decompiler.decompileFunction(function, timeout, progress);
					if (result.decompileCompleted() && result.getDecompiledFunction() != null) {
						code = result.getDecompiledFunction().getC();
					}
					else {
						problem = result.getErrorMessage();
					}
				}
				catch (RuntimeException e) {
					problem = e.toString();
				}
				monitor.checkCancelled();
				processed++;
				if (code != null) {
					publish(output, code);
					Files.deleteIfExists(error);
					done++;
				}
				else {
					StringBuilder detail = new StringBuilder().append(Instant.now()).append('\n')
						.append(function.getName()).append(" @ ").append(entry).append('\n')
						.append(problem).append('\n');
					for (var range : function.getBody().getAddressRanges()) {
						detail.append(range).append('\n');
					}
					detail.append("Attempt: ").append(System.getenv("GHIDRA_CHECKPOINT_ATTEMPT")).append('\n');
					publish(history.resolve(key + "-" + java.util.UUID.randomUUID() + ".txt"), detail.toString());
					publish(error, detail.toString());
					failed++;
					if (!keepGoing) {
						Files.deleteIfExists(root.resolve("active-function"));
						break;
					}
				}
				Files.deleteIfExists(root.resolve("active-function"));
				long now = System.nanoTime();
				if (now - last >= 5_000_000_000L) {
					println("Decompiled %d/%d (%.1f%%), failed %d, unvisited %d, cursor %s, pass ETA %.1fs"
						.formatted(done, total, done * 100.0 / total, failed, total - done - failed, entry, (now - start) * 1e-9 * (total - done - failed) / processed));
					last = now;
				}
			}
			String summary = "completed=%d total=%d failed=%d attemptedThisPass=%d"
				.formatted(done, total, failed, processed);
			println(summary);
			if (done == total && failed == 0) {
				publish(root.resolve("decompilation.pass"), summary + "\n");
			}
		}
		finally {
			decompiler.dispose();
		}
	}
}
