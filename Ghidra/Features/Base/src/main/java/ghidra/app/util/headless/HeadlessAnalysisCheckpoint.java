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
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.concurrent.TimeUnit;

import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager.QueueCaptureResult;
import ghidra.app.util.importer.AnalysisProgressMonitor;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/** Publishes a packed database and its pending queue as one directory at a root task boundary. */
final class HeadlessAnalysisCheckpoint {
	private final Program program;
	private final AutoAnalysisManager manager;
	private final Path directory;
	private final long interval;
	private int transactionId;
	private long next;
	private Path previous, older;

	enum Phase {
		DISABLED, WAITING_FOR_BOUNDARY, CAPTURING_QUEUE, PACKING_DATABASE, VALIDATING_QUEUE,
		PUBLISHING, DEFERRED, PUBLISHED, FAILED
	}

	record Generation(String directory, long publishedAtEpochMillis, long saveDurationMillis) {}

	record Status(Phase phase, String detail, long minimumIntervalSeconds,
			long lastAttemptAtEpochMillis, Generation lastGeneration) {}

	private volatile Status status;

	Status status() {
		return status;
	}

	private void updateStatus(Phase phase, String detail) {
		status = new Status(phase, detail, status.minimumIntervalSeconds(),
			status.lastAttemptAtEpochMillis(), status.lastGeneration());
	}

	void restoredFrom(Path source) {
		Path generation = source.toAbsolutePath().normalize().getParent();
		long publishedAt = generation.toFile().lastModified();
		status = new Status(Phase.WAITING_FOR_BOUNDARY, "Pending queue restored",
			status.minimumIntervalSeconds(), 0,
			new Generation(generation.toString(), publishedAt, 0));
	}

	HeadlessAnalysisCheckpoint(Program program, AutoAnalysisManager manager, int transactionId,
			Path explicitDirectory, Integer explicitInterval) {
		this.program = program;
		this.manager = manager;
		this.transactionId = transactionId;
		String legacy = System.getenv("GHIDRA_CHECKPOINT_SNAPSHOTS");
		directory = explicitDirectory != null ? explicitDirectory
				: legacy != null && Boolean.getBoolean("ghidra.analysis.checkpoint")
						? Path.of(legacy) : null;
		long intervalSeconds = explicitInterval != null ? explicitInterval
				: Long.getLong("ghidra.analysis.checkpointSeconds", 300L);
		interval = TimeUnit.SECONDS.toNanos(intervalSeconds);
		status = new Status(enabled() ? Phase.WAITING_FOR_BOUNDARY : Phase.DISABLED, null,
			intervalSeconds, 0, null);
	}

	boolean enabled() {
		return directory != null;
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
		status = new Status(Phase.CAPTURING_QUEUE, null, status.minimumIntervalSeconds(),
			System.currentTimeMillis(), status.lastGeneration());
		var transaction = program.getCurrentTransactionInfo();
		if (transaction == null || transaction.getOpenSubTransactions().size() != 1) {
			updateStatus(Phase.DEFERRED, "OPEN_TRANSACTION_BOUNDARY");
			return;
		}
		Path temp = null;
		try {
			Path root = Files.createDirectories(directory);
			temp = Files.createTempDirectory(root, ".pending-");
			Path queue = temp.resolve("queue.gz");
			QueueCaptureResult captured = manager.writePendingQueueWithStatus(queue);
			if (captured != QueueCaptureResult.WRITTEN) {
				updateStatus(Phase.DEFERRED, captured.name());
				return;
			}
			program.endTransaction(transactionId, true);
			try {
				Path packed = temp.resolve("target.bin.gzf");
				updateStatus(Phase.PACKING_DATABASE, null);
				Msg.info(this, "Writing packed program and pending analysis queue");
				try (var progress = new AnalysisProgressMonitor("Writing analysis checkpoint", TaskMonitor.DUMMY)) {
					program.saveToPackedFile(packed.toFile(), progress);
				}
				Path verification = temp.resolve("verification.gz");
				updateStatus(Phase.VALIDATING_QUEUE, null);
				QueueCaptureResult recaptured = manager.writePendingQueueWithStatus(verification);
				if (recaptured != QueueCaptureResult.WRITTEN ||
					Files.mismatch(queue, verification) != -1) {
					updateStatus(Phase.DEFERRED, recaptured == QueueCaptureResult.WRITTEN
							? "QUEUE_CHANGED_DURING_SAVE" : recaptured.name());
					Msg.info(this, "Checkpoint deferred because the pending queue changed during save");
					return;
				}
				Files.delete(verification);
				updateStatus(Phase.PUBLISHING, null);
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
				long saveDuration = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - now);
				status = new Status(Phase.PUBLISHED, null, status.minimumIntervalSeconds(),
					status.lastAttemptAtEpochMillis(),
					new Generation(dest.toString(), System.currentTimeMillis(), saveDuration));
				Msg.info(this, "Published analysis checkpoint %s (%d packed bytes in %.2fs)"
						.formatted(dest, Files.size(dest.resolve("target.bin.gzf")), (System.nanoTime() - now) * 1e-9));
				if (older != null) {
					try {
						removeGeneration(older);
					}
					catch (IOException e) {
						Msg.warn(this, "Could not remove older checkpoint " + older, e);
					}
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
			updateStatus(Phase.FAILED, e.getMessage());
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

	record Source(Path database, Path queue, String databaseDigest, String queueDigest) {
		void verifyDatabase() throws IOException {
			verifyDigest(database, databaseDigest);
		}

		void verifyQueue() throws IOException {
			verifyDigest(queue, queueDigest);
		}
	}

	static Path resolveGeneration(Path generation) throws IOException {
		if (!Files.isDirectory(generation, LinkOption.NOFOLLOW_LINKS) ||
			generation.getFileName() == null ||
			!generation.getFileName().toString().matches("checkpoint-[0-9]+-[0-9a-f-]+")) {
			throw new IOException("Specify a published checkpoint directory: " + generation);
		}
		return generation.toRealPath();
	}

	/**
	 * Resolves an output through existing ancestors before checking it against the
	 * canonical source. Log files may also alias a source member through a hard link.
	 */
	static Path resolveRecoveryOutput(Path generation, Path output) throws IOException {
		if (output == null) {
			return null;
		}
		Path nearest = output.toAbsolutePath();
		Deque<Path> suffix = new ArrayDeque<>();
		Path real;
		while (true) {
			try {
				real = nearest.toRealPath();
				break;
			}
			catch (NoSuchFileException e) {
				if (nearest.getFileName() == null || Files.isSymbolicLink(nearest)) {
					throw e;
				}
				suffix.addFirst(nearest.getFileName());
				nearest = nearest.getParent();
			}
		}
		for (Path part : suffix) {
			real = real.resolve(part);
		}
		real = real.normalize();
		if (real.startsWith(generation)) {
			throw new IOException("Recovery output must be outside the source checkpoint: " + output);
		}
		if (Files.isRegularFile(real)) {
			for (String part : new String[] { "target.bin.gzf", "queue.gz", "sha256" }) {
				Path input = generation.resolve(part);
				if (Files.exists(input) && Files.isSameFile(input, real)) {
					throw new IOException("Recovery output aliases a source checkpoint file: " + output);
				}
			}
		}
		return real;
	}

	static Source verify(Path generation) throws IOException {
		Path canonical = resolveGeneration(generation);
		Path checksums = canonical.resolve("sha256");
		if (!Files.isRegularFile(checksums, LinkOption.NOFOLLOW_LINKS) || Files.size(checksums) > 132) {
			throw new IOException("Invalid checkpoint checksum file: " + checksums);
		}
		var hashes = Files.readAllLines(checksums);
		if (hashes.size() != 2 || hashes.stream().anyMatch(hash -> !hash.matches("[0-9a-f]{64}"))) {
			throw new IOException("Invalid checkpoint checksum file: " + checksums);
		}
		Source source = new Source(canonical.resolve("target.bin.gzf"), canonical.resolve("queue.gz"),
			hashes.get(0), hashes.get(1));
		source.verifyDatabase();
		source.verifyQueue();
		return source;
	}

	private static void verifyDigest(Path file, String expected) throws IOException {
		if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS) || !sha256(file).equals(expected)) {
			throw new IOException("Checkpoint checksum mismatch or missing file: " + file);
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
