// Replay journaled callback inputs against a private copy of an incomplete analysis.
// @category Analysis
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.zip.GZIPInputStream;

import com.google.gson.stream.JsonReader;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.*;

public class ReplayAnalysisInputs extends GhidraScript {
	public void run() throws Exception {
		var manager = AutoAnalysisManager.getAnalysisManager(currentProgram);
		manager.initializeOptions();
		var factory = currentProgram.getAddressFactory();
		int count = 0;
		for (String path : Files.readAllLines(Path.of(getScriptArgs()[0]))) {
			monitor.checkCancelled();
			String key = null, name = null, operation = null;
			AddressSet ranges = new AddressSet();
			long expected = -1;
			try (var in = new JsonReader(new InputStreamReader(
					new GZIPInputStream(Files.newInputStream(Path.of(path))), StandardCharsets.UTF_8))) {
				in.beginObject();
				while (in.hasNext()) {
					switch (in.nextName()) {
						case "program" -> {
							if (!currentProgram.getName().equals(in.nextString())) {
								throw new IOException("Journal program mismatch");
							}
						}
						case "scheduler" -> key = in.nextString();
						case "analyzer" -> name = in.nextString();
						case "operation" -> operation = in.nextString();
						case "addresses" -> expected = in.nextLong();
						case "ranges" -> {
							in.beginArray();
							while (in.hasNext()) {
								in.beginArray();
								Address from = factory.getAddress(in.nextString());
								Address to = factory.getAddress(in.nextString());
								if (from == null || to == null) {
									throw new IOException("Journal address cannot be resolved");
								}
								ranges.addRange(from, to);
								in.endArray();
							}
							in.endArray();
						}
						default -> in.skipValue();
					}
				}
				in.endObject();
			}
			var analyzer = manager.getCheckpointAnalyzer(key);
			if (analyzer == null || ranges.isEmpty() || expected != ranges.getNumAddresses()) {
				throw new IOException("Unusable analyzer input: " + path);
			}
			println("Replaying %s %s, %d addresses in %d ranges".formatted(
				name, operation, expected, ranges.getNumAddressRanges()));
			var log = new MessageLog();
			boolean ok = switch (operation) {
				case "added" -> analyzer.added(currentProgram, ranges, monitor, log);
				case "removed" -> analyzer.removed(currentProgram, ranges, monitor, log);
				default -> throw new IOException("Unknown analyzer operation: " + operation);
			};
			if (log.hasMessages()) {
				println(log.toString());
			}
			if (!ok || monitor.isCancelled()) {
				throw new IOException("Unsuccessful callback: " + path);
			}
			count++;
		}
		analyzeChanges(currentProgram);
		monitor.checkCancelled();
		println("CHECKPOINT_RANGE_REPLAY_RETURNED " + count);
	}
}
