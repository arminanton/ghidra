/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.headless;

import java.io.IOException;
import java.nio.file.*;
import java.util.concurrent.*;
import java.util.function.Supplier;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.plugin.core.analysis.AnalysisRunStatus;
import ghidra.app.plugin.core.analysis.AnalysisWorkEstimate;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.util.Msg;

/** Publishes observation data from the same scheduler the headless launcher is running. */
final class HeadlessAnalysisStatus implements AutoCloseable {
	enum Phase {
		ANALYZING, DRAINED, TIMED_OUT, INTERRUPTED
	}

	record Inventory(String language, long mappedAddresses, int blocks, long executableAddresses,
			int knownFunctions) {

		static Inventory of(Program program) {
			var memory = program.getMemory();
			long executableAddresses = 0;
			MemoryBlock[] blocks = memory.getBlocks();
			for (MemoryBlock block : blocks) {
				if (block.isExecute()) {
					executableAddresses += block.getSize();
				}
			}
			return new Inventory(program.getLanguageID().toString(), memory.getNumAddresses(),
				blocks.length, executableAddresses, program.getFunctionManager().getFunctionCount());
		}
	}

	private record Status(int schemaVersion, String program, long pid, long sampleAtEpochMillis,
			long elapsedMillis, Phase phase, Inventory initialInventory, AnalysisRunStatus scheduler,
			AnalysisWorkEstimate workEstimate, HeadlessAnalysisCheckpoint.Status checkpoint,
			Long checkpointAgeMillis) {}

	private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();

	private final Path destination;
	private final String program;
	private final Inventory inventory;
	private final Supplier<AnalysisRunStatus> scheduler;
	private final Supplier<HeadlessAnalysisCheckpoint.Status> checkpoint;
	private final long start = System.nanoTime();
	private final ScheduledExecutorService executor;
	private Phase finish = Phase.INTERRUPTED;
	private boolean closed;
	private boolean warned;

	HeadlessAnalysisStatus(Path destination, String program, Inventory inventory,
			Supplier<AnalysisRunStatus> scheduler,
			Supplier<HeadlessAnalysisCheckpoint.Status> checkpoint) {
		this.destination = destination;
		this.program = program;
		this.inventory = inventory;
		this.scheduler = scheduler;
		this.checkpoint = checkpoint;
		executor = Executors.newSingleThreadScheduledExecutor(runnable -> {
			Thread thread = new Thread(runnable, "Headless analysis status");
			thread.setDaemon(true);
			return thread;
		});
		publish(Phase.ANALYZING);
		executor.scheduleWithFixedDelay(() -> publish(Phase.ANALYZING), 1, 1, TimeUnit.SECONDS);
	}

	void finish(Phase phase) {
		finish = phase;
	}

	private synchronized void publish(Phase phase) {
		if (closed) {
			return;
		}
		try {
			long now = System.currentTimeMillis();
			var recovery = checkpoint.get();
			var generation = recovery.lastGeneration();
			Long checkpointAge = generation == null || generation.publishedAtEpochMillis() == 0
					? null : Math.max(0, now - generation.publishedAtEpochMillis());
			AnalysisRunStatus run = scheduler.get();
			var status = new Status(1, program, ProcessHandle.current().pid(), now,
				TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start), phase, inventory,
				run, run == null ? null : run.getWorkEstimate(), recovery, checkpointAge);
			Path temp = Files.createTempFile(destination.getParent(), ".analysis-status-", ".tmp");
			try {
				Files.writeString(temp, GSON.toJson(status) + "\n");
				Files.move(temp, destination, StandardCopyOption.ATOMIC_MOVE,
					StandardCopyOption.REPLACE_EXISTING);
			}
			finally {
				Files.deleteIfExists(temp);
			}
			warned = false;
		}
		catch (IOException | RuntimeException e) {
			if (!warned) {
				Msg.warn(this, "Could not publish analysis status to " + destination, e);
				warned = true;
			}
		}
	}

	@Override
	public synchronized void close() {
		executor.shutdown();
		publish(finish);
		closed = true;
	}
}
