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

import static org.junit.Assert.*;

import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;

import org.junit.*;
import org.junit.rules.TemporaryFolder;

import db.TerminatedTransactionException;
import generic.test.AbstractGenericTest;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.SourceType;
import ghidra.util.task.TaskMonitor;

public class FrozenProgramViewTest extends AbstractGenericTest {
	@Rule
	public TemporaryFolder temporary = new TemporaryFolder();

	@Test
	public void independentlyReopensTheFrozenViewAndServesNewHostQueries() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("Frozen view", ProgramBuilder._TOY);
		try {
			ProgramDB source = builder.getProgram();
			builder.createMemory("code", "0x1000", 16);
			Address entry = address(source, 0x1000);
			Address initiallyMissingLabel = address(source, 0x1004);
			Path checkpoint = temporary.getRoot().toPath().resolve("program.gzf");
			int initial = source.startTransaction("Initial bytes and symbol");
			try {
				source.getMemory().setByte(entry, (byte) 42);
				source.getSymbolTable().createLabel(entry, "frozen_entry", SourceType.USER_DEFINED);
				source.setExecutableSHA256("1".repeat(64));
			}
			finally {
				source.endTransaction(initial, true);
			}
			builder.withTransaction(() -> source.getOptions(Program.PROGRAM_INFO)
					.setString("Undo fixture", "later"));
			source.undo();
			assertTrue(source.canUndo());
			assertTrue(source.canRedo());
			String undo = source.getUndoName();
			String redo = source.getRedoName();
			int undoCount = source.getDBHandle().getAvailableUndoCount();
			int redoCount = source.getDBHandle().getAvailableRedoCount();
			long revision = source.getModificationNumber();
			long database = source.getDBHandle().getDatabaseId();
			boolean changed = source.isChanged();

			var identity = FrozenProgramView.capture(source, checkpoint, TaskMonitor.DUMMY);
			assertEquals(database, identity.databaseId());
			assertEquals("1".repeat(64), identity.originalExecutableSha256());
			assertEquals(revision, source.getModificationNumber());
			assertEquals(database, source.getDBHandle().getDatabaseId());
			assertEquals(changed, source.isChanged());
			assertEquals(undo, source.getUndoName());
			assertEquals(redo, source.getRedoName());
			assertEquals(undoCount, source.getDBHandle().getAvailableUndoCount());
			assertEquals(redoCount, source.getDBHandle().getAvailableRedoCount());
			if (Files.getFileStore(checkpoint).supportsFileAttributeView("posix")) {
				assertEquals(PosixFilePermissions.fromString("rw-------"),
					Files.getPosixFilePermissions(checkpoint));
			}

			int changedLive = source.startTransaction("Change live bytes and annotations");
			try {
				source.getMemory().setByte(entry, (byte) 99);
				source.getSymbolTable().getPrimarySymbol(entry)
						.setName("live_entry", SourceType.USER_DEFINED);
				source.getSymbolTable().createLabel(initiallyMissingLabel, "late_symbol",
					SourceType.USER_DEFINED);
			}
			finally {
				source.endTransaction(changedLive, true);
			}
			assertEquals("live_entry", callback(source).getCodeLabel(entry));
			assertEquals("late_symbol", callback(source).getCodeLabel(initiallyMissingLabel));
			try (var frozen = FrozenProgramView.open(checkpoint, identity, TaskMonitor.DUMMY)) {
				Program view = frozen.program();
				assertNotSame(source, view);
				assertFalse(view.isChangeable());
				assertThrows(TerminatedTransactionException.class,
					() -> view.startTransaction("Write the frozen database"));

				// Neither callback query was served during capture. These values remain tied
				// to the saved program, including the miss after creation in the source.
				DecompileCallback queries = callback(view);
				assertArrayEquals(new byte[] { 42 }, queries.getBytes(address(view, 0x1000), 1));
				assertEquals("frozen_entry", queries.getCodeLabel(address(view, 0x1000)));
				assertNull(queries.getCodeLabel(address(view, 0x1004)));
			}

			var bytes = Files.readAllBytes(checkpoint);
			bytes[bytes.length / 2] ^= 1;
			Files.write(checkpoint, bytes);
			assertThrows(IOException.class,
				() -> FrozenProgramView.open(checkpoint, identity, TaskMonitor.DUMMY));
			assertEquals((byte) 99, source.getMemory().getByte(entry));
		}
		finally {
			builder.dispose();
		}
	}

	@Test
	public void rejectsActiveTransactionsWithoutReplacingOutputOrEndingTheTransaction()
			throws Exception {
		ProgramBuilder builder = new ProgramBuilder("Active view", ProgramBuilder._TOY);
		try {
			ProgramDB source = builder.getProgram();
			Path destination = temporary.getRoot().toPath().resolve("active.gzf");
			int transaction = source.startTransaction("Uncommitted work");
			try {
				source.getOptions(Program.PROGRAM_INFO).setString("Active fixture", "pending");
				assertThrows(IOException.class,
					() -> FrozenProgramView.capture(source, destination, TaskMonitor.DUMMY));
				assertFalse(Files.exists(destination));
				assertNotNull(source.getCurrentTransactionInfo());
			}
			finally {
				source.endTransaction(transaction, false);
			}
			Files.writeString(destination, "existing file");
			assertThrows(FileAlreadyExistsException.class,
				() -> FrozenProgramView.capture(source, destination, TaskMonitor.DUMMY));
			assertEquals("existing file", Files.readString(destination));
		}
		finally {
			builder.dispose();
		}
	}

	private static Address address(Program program, long offset) {
		return program.getAddressFactory().getDefaultAddressSpace().getAddress(offset);
	}

	private static DecompileCallback callback(Program program) {
		return new DecompileCallback(program, program.getLanguage(), program.getCompilerSpec(), null);
	}
}
