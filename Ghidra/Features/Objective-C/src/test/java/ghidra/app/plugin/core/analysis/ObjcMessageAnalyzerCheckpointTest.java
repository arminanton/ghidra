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
package ghidra.app.plugin.core.analysis;

import static org.junit.Assert.*;

import java.util.Map;

import org.junit.Test;

import generic.test.AbstractGenericTest;
import ghidra.app.services.AnalyzerCheckpointState;
import ghidra.program.database.ProgramBuilder;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.address.Address;

public class ObjcMessageAnalyzerCheckpointTest extends AbstractGenericTest {

	@Test
	@SuppressWarnings("unchecked")
	public void captureBoundsGrowingCachesWithinMaxStateBytesAndRestoresCounters() throws Exception {
		ProgramBuilder builder = new ProgramBuilder("ObjcMsgBounded", ProgramBuilder._X64);
		try {
			builder.createMemory("text", "0x1000", 0x1000);
			ProgramDB program = builder.getProgram();
			ObjcMessageAnalyzer analyzer = new ObjcMessageAnalyzer();

			Map<String, Integer> offsets =
				(Map<String, Integer>) getInstanceField("classExternalSymbolOffset", analyzer);
			Map<Address, String> selectors =
				(Map<Address, String>) getInstanceField("stubSelectors", analyzer);

			String bigKey = "cls_" + "A".repeat(70000);
			offsets.put(bigKey, 999);
			String padding = "P".repeat(256);
			int totalOffsets = 3000;
			for (int i = 0; i < totalOffsets; i++) {
				offsets.put(String.format("class_%05d_%s", i, padding), (i % ghidra.app.util.opinion.MachoProgramBuilder.UNDEFINED_SYMBOL_SPACING) + 1);
			}
			int totalSelectors = 3000;
			for (int i = 0; i < totalSelectors; i++) {
				Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(0x1000L + i * 4L);
				selectors.put(addr, String.format("sel_%05d_%s:", i, padding));
			}

			setInstanceField("attemptedFunctions", analyzer, 42L);
			setInstanceField("unavailableFunctions", analyzer, 3L);
			setInstanceField("failedBatch", analyzer, false);

			byte[] captured = analyzer.captureCheckpointState(program);
			assertNotNull("Expected bounded non-null checkpoint state", captured);
			assertTrue("Expected state <= MAX_STATE_BYTES, got " + captured.length,
				captured.length <= AnalyzerCheckpointState.MAX_STATE_BYTES);

			ObjcMessageAnalyzer restored = new ObjcMessageAnalyzer();
			restored.restoreCheckpointState(program, captured);

			assertEquals(42L, getInstanceField("attemptedFunctions", restored));
			assertEquals(3L, getInstanceField("unavailableFunctions", restored));

			Map<String, Integer> restoredOffsets =
				(Map<String, Integer>) getInstanceField("classExternalSymbolOffset", restored);
			Map<Address, String> restoredSelectors =
				(Map<Address, String>) getInstanceField("stubSelectors", restored);

			assertFalse("Oversized key (>65535 bytes) must be omitted", restoredOffsets.containsKey(bigKey));
			assertFalse("Expected non-empty subset of offsets to fit", restoredOffsets.isEmpty());
			assertTrue("Expected overflowing caches to be truncated to fit MAX_STATE_BYTES",
				restoredOffsets.size() < totalOffsets || restoredSelectors.size() < totalSelectors);
		}
		finally {
			builder.dispose();
		}
	}
}
