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

import java.io.*;
import java.nio.file.*;
import java.nio.channels.FileChannel;

import ghidra.app.util.importer.AnalysisProgressMonitor;
import java.util.concurrent.TimeUnit;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Publishes a packed database and its pending queue as one directory at a root task boundary. */
final class HeadlessAnalysisCheckpoint {
	private final Program program;
	private final AutoAnalysisManager manager;
	private final String directory;
	private final long interval;
	private int transactionId;
	private long next;
	private Path previous, older;

	HeadlessAnalysisCheckpoint(Program program, AutoAnalysisManager manager, int transactionId) {
		this.program = program;
		this.manager = manager;
		this.transactionId = transactionId;
		directory = System.getenv("GHIDRA_CHECKPOINT_SNAPSHOTS");
		interval = TimeUnit.SECONDS.toNanos(Long.getLong("ghidra.analysis.checkpointSeconds", 300L));
	}

	boolean enabled() {
		return directory != null && Boolean.getBoolean("ghidra.analysis.checkpoint");
	}

	int transactionId() {
		return transactionId;
	}

	void saveIfDue() {
		long now = System.nanoTime();
		if (next != 0 && now - next < 0) {
			return;
		}
		next = now + Math.min(interval, TimeUnit.SECONDS.toNanos(5));
		var transaction = program.getCurrentTransactionInfo();
		if (transaction == null || transaction.getOpenSubTransactions().size() != 1) {
			return;
		}
		Path temp = null;
		try {
			Path root = Files.createDirectories(Path.of(directory));
			temp = Files.createTempDirectory(root, ".pending-");
			Path queue = temp.resolve("queue.gz");
			if (!manager.writePendingQueue(queue)) {
				return;
			}
			program.endTransaction(transactionId, true);
			try {
				Path packed = temp.resolve("target.bin.gzf");
				Msg.info(this, "Writing packed program and pending analysis queue");
				try (var progress = new AnalysisProgressMonitor("Writing analysis checkpoint", TaskMonitor.DUMMY)) {
					program.saveToPackedFile(packed.toFile(), progress);
				}
				Path verification = temp.resolve("verification.gz");
				if (!manager.writePendingQueue(verification) || Files.mismatch(queue, verification) != -1) {
					Msg.info(this, "Checkpoint deferred because the pending queue changed during save");
					return;
				}
				Files.delete(verification);
				Path dest = root.resolve("checkpoint-" + System.currentTimeMillis() + "-" +
					java.util.UUID.randomUUID());
				Path checksums = temp.resolve("sha256");
				Files.writeString(checksums, sha256(packed) + "\n" + sha256(queue) + "\n");
				sync(checksums, StandardOpenOption.WRITE);
				sync(packed, StandardOpenOption.WRITE);
				sync(queue, StandardOpenOption.WRITE);
				sync(temp, StandardOpenOption.READ);
				Files.move(temp, dest, StandardCopyOption.ATOMIC_MOVE);
				temp = null;
				sync(root, StandardOpenOption.READ);
				Msg.info(this, "Published analysis checkpoint %s (%d packed bytes in %.2fs)"
						.formatted(dest, Files.size(dest.resolve("target.bin.gzf")), (System.nanoTime() - now) * 1e-9));
				if (older != null) {
					removeGeneration(older);
				}
				older = previous;
				previous = dest;
				next = System.nanoTime() + interval;
			}
			finally {
				transactionId = program.startTransaction("Analysis");
			}
		}
		catch (IOException | CancelledException e) {
			if (Boolean.getBoolean("ghidra.analysis.stopOnFailure")) {
				throw new IllegalStateException("Could not publish analysis checkpoint", e);
			}
			Msg.error(this, "Could not publish analysis checkpoint", e);
			next = System.nanoTime() + Math.max(interval, TimeUnit.SECONDS.toNanos(30));
		}
		finally {
			if (temp != null) {
				try {
					removeGeneration(temp);
				}
				catch (IOException e) {
					Msg.warn(this, "Could not remove incomplete checkpoint " + temp, e);
				}
			}
		}
	}

	private static String sha256(Path file) throws IOException {
		try {
			var digest = java.security.MessageDigest.getInstance("SHA-256");
			try (var data = new java.security.DigestInputStream(Files.newInputStream(file), digest)) {
				data.transferTo(OutputStream.nullOutputStream());
			}
			return java.util.HexFormat.of().formatHex(digest.digest());
		}
		catch (java.security.NoSuchAlgorithmException impossible) {
			throw new AssertionError(impossible);
		}
	}

	private static void sync(Path path, StandardOpenOption mode) throws IOException {
		try (var channel = FileChannel.open(path, mode)) {
			channel.force(true);
		}
	}

	private static void removeGeneration(Path path) throws IOException {
		Files.deleteIfExists(path.resolve("queue.gz"));
		Files.deleteIfExists(path.resolve("verification.gz"));
		Files.deleteIfExists(path.resolve("sha256"));
		Files.deleteIfExists(path.resolve("target.bin.gzf"));
		Files.delete(path);
	}
}
