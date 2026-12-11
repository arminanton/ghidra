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

import static ghidra.app.decompiler.HostedDecompilerSession.CutMode.*;
import static org.junit.Assert.*;

import java.io.IOException;
import java.nio.file.*;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import ghidra.app.decompiler.HostedDecompilerSession.Worker;
import ghidra.app.decompiler.HostedDecompilerSession.WorkerProgress;

public class HostedWorkerProgressTest {
	@Rule
	public TemporaryFolder tmp = new TemporaryFolder();

	private static final String FLOW = """
		{"version":1,"state":"suspended","phase":"flow-instruction","ruleAttempts":0,
		"preservedRuleAttempts":0,"executedRuleAttempts":0,"workUnits":12,
		"preservedWorkUnits":0,"executedWorkUnits":12,"earlyRemovals":0,
		"preservedEarlyRemovals":0,"executedEarlyRemovals":0}
		""";

	@Test
	public void selectedWorkUnitBudgetIsExclusiveAndPositive() {
		Path app = Path.of("runner");
		Path module = Path.of("module");
		var worker = new Worker(app, app, module, NATIVE_WORK_UNITS);
		Path receipt = Path.of("status.json");
		var start = worker.start(Path.of("cut"), receipt, 8);
		assertEquals("8", start.get(start.indexOf("--after-work-units") + 1));
		assertEquals(receipt.toString(), start.get(start.indexOf("--status-file") + 1));
		assertFalse(start.contains("--after-rules"));
		assertFalse(start.contains("--inside-early-removal"));
		var advance = worker.advance(Path.of("old"), Path.of("next"), receipt, 2);
		assertEquals("2", advance.get(advance.indexOf("--after-work-units") + 1));
		assertFalse(worker.resume(Path.of("old"), receipt).contains("--after-work-units"));
		assertThrows(IllegalArgumentException.class, () -> worker.start(Path.of("cut"), receipt, 0));
		var legacy = new Worker(app, app, module, true);
		assertTrue(legacy.insideEarlyRemoval());
		assertTrue(legacy.start(Path.of("cut"), receipt, 1).contains("--inside-early-removal"));
	}

	@Test
	public void zeroRuleWorkCutAndExactSuccessorCountersAreAccepted() throws IOException {
		var prior = load(FLOW);
		prior.verify(true, NATIVE_WORK_UNITS, 12, null);
		var resumed = new WorkerProgress(1, "completed", "decompilation-complete",
			100, 0, 100, 82, 12, 70, 4, 0, 4);
		resumed.verify(false, NATIVE_WORK_UNITS, 0, prior);
		assertThrows(IOException.class, () -> resumed.verify(false, NATIVE_WORK_UNITS, 0, null));
		assertThrows(IOException.class, () -> prior.verify(true, SETTLED_RULES, 12, null));
		assertThrows(IOException.class, () -> prior.verify(true, NATIVE_WORK_UNITS, 13, null));
		assertThrows(IOException.class, () -> prior.verify(false, NATIVE_WORK_UNITS, 0, null));
	}

	@Test
	public void malformedReceiptsAndUnsupportedModesAreRejected() throws IOException {
		assertThrows(IOException.class, () -> load(FLOW.replace("\"executedRuleAttempts\":0,", "")));
		assertThrows(IOException.class, () -> load(FLOW.replace("\"workUnits\":12", "\"workUnits\":12.5")));
		assertThrows(IOException.class, () -> load(FLOW.replace("\"workUnits\":12", "\"workUnits\":-12")));
		assertThrows(IOException.class, () -> load(FLOW.replace("\"workUnits\":12",
			"\"workUnits\":4294967296")));
		assertThrows(IOException.class, () -> load(FLOW.replace("\"workUnits\":12", "\"workUnits\":13"))
			.verify(true, NATIVE_WORK_UNITS, 12, null));
		assertThrows(IOException.class,
			() -> HostedDecompilerSession.validateCutMetadata("FOREIGN_MODE", 12, false));
		assertThrows(IOException.class,
			() -> HostedDecompilerSession.validateCutMetadata("NATIVE_WORK_UNITS", 12, true));
	}

	private WorkerProgress load(String text) throws IOException {
		Path status = tmp.newFile().toPath();
		Files.writeString(status, text);
		return WorkerProgress.read(status);
	}
}
