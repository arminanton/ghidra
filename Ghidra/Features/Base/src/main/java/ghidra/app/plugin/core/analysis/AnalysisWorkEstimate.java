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

import java.util.Locale;

/**
 * Conditional estimate of the serial service time for work that has already been queued.
 * Coverage is explicit because later discoveries, arbitrary commands and new analyzers can
 * have no comparable timing samples. This estimate does not include export or suspended work.
 */
public record AnalysisWorkEstimate(double estimatedQueueSeconds, int pricedCallbacks,
		int unpricedCallbacks, Double activePhaseSeconds) {

	public static AnalysisWorkEstimate from(AnalysisRunStatus status) {
		double seconds = 0;
		int priced = 0;
		for (var work : status.workloads()) {
			if (work.queued() == 0 || work.pendingAddedAddresses() < 0 ||
				work.pendingRemovedAddresses() < 0) {
				continue;
			}
			double input = (double) work.pendingAddedAddresses() + work.pendingRemovedAddresses();
			double estimate = estimateSeconds(input, work.queued(), work.completedInputAddresses(),
				work.completedAddressCallbacks(), work.completedAddressElapsedNanos());
			if (Double.isFinite(estimate)) {
				seconds += estimate;
				priced += work.queued();
			}
		}
		Double active = null;
		if (status.active() != null && status.active().phase() != null) {
			double phase = status.active().phase().remainingSeconds();
			if (Double.isFinite(phase) && phase > 0) {
				active = phase;
			}
		}
		return new AnalysisWorkEstimate(seconds, priced, Math.max(0, status.queued()-priced), active);
	}

	/**
	* Avoid extrapolating a single warmup or pricing a huge batch from tiny jobs.
	* This is a local heuristic, not a statistical confidence interval.
	*/
	static double estimateSeconds(double pending, int queued, long measured, long samples,
			long nanos) {
		if (queued <= 0 || samples < 3 || pending <= 0 || measured <= 0 || nanos <= 0) {
			return Double.NaN;
		}
		double sizeRatio = (pending / queued) / ((double) measured / samples);
		if (sizeRatio < 0.25 || sizeRatio > 4.0) {
			return Double.NaN;
		}
		return (pending / measured) * nanos / 1.0e9;
	}

	public String toDisplayString() {
		if (pricedCallbacks + unpricedCallbacks == 0) {
			return "No waiting callbacks in this queue sample.";
		}
		if (pricedCallbacks == 0) {
			return "Queued time unknown: no comparable timing samples for " + unpricedCallbacks +
				" waiting callbacks.";
		}
		return String.format(Locale.ROOT,
			"Estimated serial work for %d waiting callbacks: %.1f s; %d without a comparable " +
			"estimate. Additional discoveries can increase this workload.",
			pricedCallbacks, estimatedQueueSeconds, unpricedCallbacks);
	}
}
