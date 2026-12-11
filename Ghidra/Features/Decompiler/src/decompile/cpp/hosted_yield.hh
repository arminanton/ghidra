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
#ifndef GHIDRA_HOSTED_YIELD_HH
#define GHIDRA_HOSTED_YIELD_HH

#ifdef GHIDRA_HOSTED_WASM
namespace ghidra {
// Completed units only, observed before the next unit starts. No hook performs a host query.
enum class HostedWork {
  rule = 0,
  flowInstruction = 1,
  heritageVarnode = 2,
  termOperand = 3,
  heritagePhiRange = 4,
};
void recordHostedWork(HostedWork phase);
}
#endif

#endif
