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
package ghidra.app.decompiler;

import java.io.*;
import java.nio.channels.FileChannel;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.DigestInputStream;
import java.util.HexFormat;
import java.util.Objects;

import db.DBHandle;
import ghidra.framework.Application;
import ghidra.framework.data.OpenMode;
import ghidra.framework.store.FolderItem;
import ghidra.framework.store.db.PackedDatabase;
import ghidra.framework.store.local.ItemSerializer;
import ghidra.program.database.ProgramContentHandler;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.lang.Language;
import ghidra.program.model.listing.Program;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.VersionException;
import ghidra.util.task.TaskMonitor;

/**
 * A private, immutable ProgramDB from which a decompiler can serve queries, including
 * queries reached for the first time after restoring native state. The packed snapshot
 * contains the program database at one committed boundary, including saved and committed
 * in-memory changes. A recovery caller stores the identity with its native checkpoint.
 */
public final class FrozenProgramView implements AutoCloseable {

	/**
	 * Identity of the packed program bytes and the program they reopen as. Keep this record
	 * with the caller's trusted recovery data. Native executable, specification contents,
	 * request options and decompiler state are the caller's separate execution identity.
	 */
	public record Identity(String packedSha256, long packedBytes, String applicationVersion,
			String applicationRelease, long databaseId, String programName, String originalExecutableSha256,
			String imageBase, String language, int languageVersion, int languageMinorVersion,
			String compilerSpec) {}

	private final Identity identity;
	private final Object consumer;
	private final ProgramDB program;
	private final Path scratch;
	private boolean closed;

	private FrozenProgramView(Object consumer, ProgramDB program, Path scratch, Identity identity) {
		this.identity = identity;
		this.consumer = consumer;
		this.program = program;
		this.scratch = scratch;
	}

	/**
	 * Capture a committed database, verify that it opens as an immutable program, and publish
	 * the packed file at an absent destination. The destination's filesystem must support
	 * an exclusive hard-link publication. The recovery owner controls its parent directory.
	 * Capture uses a private buffer-file copy of the source's committed image.
	 * @param source program database to capture
	 * @param destination absent path to the packed program
	 * @param monitor progress and cancellation
	 * @return identity to record with the native checkpoint
	 * @throws IOException if capture or publication fails
	 * @throws VersionException if the copy cannot be opened under this installation
	 * @throws CancelledException if the capture is cancelled
	 */
	public static Identity capture(ProgramDB source, Path destination, TaskMonitor monitor)
			throws IOException, VersionException, CancelledException {
		Objects.requireNonNull(source);
		Objects.requireNonNull(monitor);
		Path target = destination.toAbsolutePath();
		if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
			throw new FileAlreadyExistsException(target.toString());
		}
		try (var working = new Scratch(Files.createTempDirectory("ghidra-view-source-"));
				var staged = new Scratch(Files.createTempDirectory(target.getParent(),
					".ghidra-view-stage-"))) {
			Path buffer = working.directory.resolve("source.buf");
			Path packed = staged.directory.resolve("program.gzf");
			source.getDBHandle().copyCommittedSnapshot(buffer.toFile(), monitor);
			if (Files.getFileStore(packed.getParent()).supportsFileAttributeView("posix")) {
				Files.createFile(packed, PosixFilePermissions.asFileAttribute(
					PosixFilePermissions.fromString("rw-------")));
			}
			try (InputStream input = new BufferedInputStream(Files.newInputStream(buffer))) {
				ItemSerializer.outputItem("frozen-program", ProgramContentHandler.PROGRAM_CONTENT_TYPE,
					FolderItem.DATABASE_FILE_TYPE, Files.size(buffer), input, packed.toFile(), monitor);
			}
			var checksum = digest(packed, null, Long.MAX_VALUE, monitor);
			Identity identity;
			Object token = new Object();
			ProgramDB reopened = openPacked(packed, monitor, token);
			try {
				identity = identify(reopened, checksum);
			}
			finally {
				reopened.release(token);
			}
			try (FileChannel channel = FileChannel.open(packed, StandardOpenOption.WRITE)) {
				channel.force(true);
			}
			monitor.checkCancelled();
			// A successful createLink publishes the complete file without replacing an existing file.
			Files.createLink(target, packed);
			try (FileChannel parent = FileChannel.open(target.getParent(), StandardOpenOption.READ)) {
				parent.force(true);
			}
			return identity;
		}
		catch (UnsupportedOperationException e) {
			throw new IOException("Snapshot destination does not support exclusive publication", e);
		}
	}

	/**
	 * Verify a private copy of the packed bytes before opening it with immutable domain
	 * semantics. No unpacking cache is used and the caller's snapshot remains separate.
	 * @param snapshot packed program created by capture
	 * @param expected identity recorded by the recovery owner
	 * @param monitor progress and cancellation
	 * @return an independently opened view. Close it after the decompiler has finished.
	 * @throws IOException if the package differs or cannot be opened
	 * @throws VersionException if the snapshot version cannot be opened
	 * @throws CancelledException if reopening is cancelled
	 */
	public static FrozenProgramView open(Path snapshot, Identity expected, TaskMonitor monitor)
			throws IOException, VersionException, CancelledException {
		Objects.requireNonNull(expected);
		Objects.requireNonNull(monitor);
		if (!Objects.equals(expected.applicationVersion(), Application.getApplicationVersion()) ||
			!Objects.equals(expected.applicationRelease(), Application.getApplicationReleaseName())) {
			throw new IOException("Frozen program view requires the application version that captured it");
		}
		try (var staging = new Scratch(Files.createTempDirectory("ghidra-frozen-view-"))) {
			Path local = staging.directory.resolve("program.gzf");
			if (!Files.isRegularFile(snapshot, LinkOption.NOFOLLOW_LINKS)) {
				throw new IOException("A regular packed program snapshot is required");
			}
			Checksum checksum;
			try (OutputStream copy = new BufferedOutputStream(Files.newOutputStream(local))) {
				checksum = digest(snapshot, copy, expected.packedBytes(), monitor);
			}
			if (!Objects.equals(expected.packedSha256(), checksum.sha256()) ||
				expected.packedBytes() != checksum.bytes()) {
				throw new IOException("Frozen program snapshot does not match the expected digest");
			}
			Object token = new Object();
			ProgramDB db = openPacked(local, monitor, token);
			boolean success = false;
			try {
				if (!expected.equals(identify(db, checksum))) {
					throw new IOException("Frozen program metadata does not match the expected identity");
				}
				success = true;
				return new FrozenProgramView(token, db, staging.keep(), expected);
			}
			finally {
				if (!success) {
					db.release(token);
				}
			}
		}
	}

	/** Content identity verified before opening this view. */
	public Identity identity() {
		return identity;
	}

	/** The independently reopened immutable program. Valid until this view closes. */
	public Program program() {
		if (closed) {
			throw new IllegalStateException("Frozen program view is closed");
		}
		return program;
	}

	@Override
	public void close() throws IOException {
		if (closed) {
			return;
		}
		closed = true;
		try (var cleanup = new Scratch(scratch)) {
			program.release(consumer);
		}
	}

	private static ProgramDB openPacked(Path packedFile, TaskMonitor monitor, Object token)
			throws IOException, VersionException, CancelledException {
		PackedDatabase packed = PackedDatabase.getPackedDatabase(packedFile.toFile(), true, monitor);
		DBHandle db = null;
		boolean success = false;
		try {
			if (!ProgramContentHandler.PROGRAM_CONTENT_TYPE.equals(packed.getContentType())) {
				throw new IOException("Snapshot does not contain a program database");
			}
			db = packed.open(monitor);
			ProgramDB program = new ProgramDB(db, OpenMode.IMMUTABLE, monitor, token);
			success = true;
			return program;
		}
		finally {
			if (!success) {
				if (db != null) {
					db.close();
				}
				else {
					packed.dispose();
				}
			}
		}
	}

	private static Identity identify(ProgramDB db, Checksum checksum) {
		Language language = db.getLanguage();
		return new Identity(checksum.sha256(), checksum.bytes(), Application.getApplicationVersion(),
			Application.getApplicationReleaseName(), db.getDBHandle().getDatabaseId(),
			db.getName(), db.getExecutableSHA256(), db.getImageBase().toString(true), db.getLanguageID().toString(),
			language.getVersion(), language.getMinorVersion(),
			db.getCompilerSpec().getCompilerSpecID().toString());
	}

	private record Checksum(String sha256, long bytes) {}

	private static Checksum digest(Path path, OutputStream copy, long limit,
			TaskMonitor monitor)
			throws IOException, CancelledException {
		monitor.checkCancelled();
		var digest = HostedQueryJournal.newDigest();
		long bytes = 0;
		try (var input = new DigestInputStream(new BufferedInputStream(Files.newInputStream(path,
				LinkOption.NOFOLLOW_LINKS)), digest)) {
			byte[] buffer = new byte[64 * 1024];
			int length;
			while ((length = input.read(buffer)) != -1) {
				monitor.checkCancelled();
				if (length > limit - bytes) {
					throw new IOException("Frozen program exceeds the expected size");
				}
				if (copy != null) {
					copy.write(buffer, 0, length);
				}
				bytes += length;
			}
		}
		return new Checksum(HexFormat.of().formatHex(digest.digest()), bytes);
	}

	private static class Scratch implements AutoCloseable {
		private Path directory;

		Scratch(Path directory) {
			this.directory = directory;
		}

		Path keep() {
			Path kept = directory;
			directory = null;
			return kept;
		}

		@Override
		public void close() throws IOException {
			if (directory != null) {
				Files.deleteIfExists(directory.resolve("program.gzf"));
				Files.deleteIfExists(directory.resolve("source.buf"));
				Files.delete(directory);
			}
		}
	}
}
