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

import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.event.HierarchyEvent;
import java.util.concurrent.ExecutionException;
import java.util.function.Function;

import javax.swing.*;
import javax.swing.table.AbstractTableModel;
import java.util.List;

import docking.WindowPosition;
import ghidra.framework.plugintool.ComponentProviderAdapter;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.listing.Program;
import ghidra.util.HelpLocation;
import ghidra.util.Msg;
import ghidra.util.Swing;

/** Live view of the analysis scheduler for the active program. */
final class AnalysisStatusProvider extends ComponentProviderAdapter {
	static final String TITLE = "Analysis Status";
	static final HelpLocation HELP = new HelpLocation("AutoAnalysisPlugin", "Analysis_Status");
	static final int MAX_CONSECUTIVE_FAILURES = 3;
	static final int BASE_REFRESH_DELAY_MS = 1000;
	private static final int[] DEFAULT_RETRY_DELAYS_MS = { 2000, 4000, 8000 };

	private final Function<AutoAnalysisManager, AnalysisRunStatus> statusSampler;
	private final JTextArea report = new JTextArea(12, 60);
	private final WorkTableModel workloads = new WorkTableModel();
	private final JPanel panel = new JPanel(new BorderLayout());
	private final JButton retryButton = new JButton("Retry");
	private final Timer refreshTimer = new Timer(BASE_REFRESH_DELAY_MS, e -> refresh());

	private int[] retryDelaysMs = DEFAULT_RETRY_DELAYS_MS;
	private int consecutiveFailures;
	private Program program;
	private AutoAnalysisManager manager;
	private SwingWorker<AnalysisRunStatus, Void> refreshWorker;
	private boolean disposed;

	AnalysisStatusProvider(PluginTool tool, String owner) {
		this(tool, owner, AutoAnalysisManager::getRunStatus);
	}

	AnalysisStatusProvider(PluginTool tool, String owner,
			Function<AutoAnalysisManager, AnalysisRunStatus> statusSampler) {
		super(tool, TITLE, owner);
		this.statusSampler = statusSampler;
		report.setEditable(false);
		report.setLineWrap(true);
		report.setWrapStyleWord(true);
		report.setText("Open a program to inspect its analysis status.");
		report.getAccessibleContext().setAccessibleName(TITLE);
		JTable table = new JTable(workloads);
		table.setAutoCreateRowSorter(true);
		table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
		table.getColumnModel().getColumn(0).setPreferredWidth(260);
		table.getAccessibleContext().setAccessibleName("Analysis workload statistics");
		JTabbedPane tabs = new JTabbedPane();
		tabs.addTab("Overview", new JScrollPane(report));
		tabs.addTab("Analyzers", new JScrollPane(table));
		retryButton.addActionListener(e -> retryRefresh());
		retryButton.setVisible(false);
		retryButton.setEnabled(false);
		JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 2));
		actions.add(retryButton);
		panel.add(tabs, BorderLayout.CENTER);
		panel.add(actions, BorderLayout.SOUTH);
		panel.addHierarchyListener(e -> {
			if ((e.getChangeFlags() & HierarchyEvent.SHOWING_CHANGED) != 0) {
				updateRefreshTimer();
			}
		});
		setHelpLocation(HELP);
		setDefaultWindowPosition(WindowPosition.BOTTOM);
		setDefaultFocusComponent(report);
	}

	@Override
	public JComponent getComponent() {
		return panel;
	}

	void programActivated(Program activeProgram) {
		Swing.runIfSwingOrRunLater(() -> updateProgram(activeProgram));
	}

	void programClosed(Program closedProgram) {
		Swing.runIfSwingOrRunLater(() -> {
			if (closedProgram == program) {
				updateProgram(null);
			}
		});
	}

	void dispose() {
		disposed = true;
		refreshTimer.stop();
		program = null;
		manager = null;
		retryButton.setEnabled(false);
		tool.removeComponentProvider(this);
	}

	void retryRefresh() {
		if (disposed || manager == null) {
			return;
		}
		consecutiveFailures = 0;
		retryButton.setVisible(false);
		refreshTimer.setInitialDelay(BASE_REFRESH_DELAY_MS);
		refreshTimer.setDelay(BASE_REFRESH_DELAY_MS);
		refreshTimer.restart();
		refresh();
	}

	void setRetryDelaysForTest(int... delaysMs) {
		this.retryDelaysMs = delaysMs;
	}

	String getReportText() {
		return report.getText();
	}

	JButton getRetryButton() {
		return retryButton;
	}

	boolean isRefreshTimerRunning() {
		return refreshTimer.isRunning();
	}

	private void updateProgram(Program activeProgram) {
		if (disposed || activeProgram == program) {
			return;
		}
		program = activeProgram;
		consecutiveFailures = 0;
		retryButton.setVisible(false);
		retryButton.setEnabled(activeProgram != null && !disposed);
		refreshTimer.setInitialDelay(BASE_REFRESH_DELAY_MS);
		refreshTimer.setDelay(BASE_REFRESH_DELAY_MS);
		workloads.setRows(List.of());
		manager = activeProgram == null ? null : AutoAnalysisManager.getAnalysisManager(program);
		setSubTitle(program == null ? "" : program.getName());
		report.setText(program == null ? "Open a program to inspect its analysis status."
				: "Reading analysis status...");
		updateRefreshTimer();
	}

	private void updateRefreshTimer() {
		if (disposed || manager == null || !panel.isShowing()) {
			refreshTimer.stop();
			return;
		}
		refresh();
		refreshTimer.start();
	}

	private void handleSampleFailure() {
		consecutiveFailures++;
		if (consecutiveFailures <= MAX_CONSECUTIVE_FAILURES) {
			int delayIndex = Math.min(consecutiveFailures - 1, retryDelaysMs.length - 1);
			int retryDelay = retryDelaysMs[delayIndex];
			report.setText("Temporarily unable to read analysis status (" + consecutiveFailures +
				"/" + MAX_CONSECUTIVE_FAILURES + "); retrying...");
			retryButton.setEnabled(!disposed && manager != null);
			retryButton.setVisible(true);
			refreshTimer.setInitialDelay(retryDelay);
			refreshTimer.setDelay(retryDelay);
			refreshTimer.restart();
		}
		else {
			refreshTimer.stop();
			report.setText("Analysis status is unavailable. Click Retry to resume.");
			retryButton.setEnabled(!disposed && manager != null);
			retryButton.setVisible(true);
		}
	}

	private void refresh() {
		if (disposed || manager == null || refreshWorker != null || !panel.isShowing()) {
			return;
		}
		AutoAnalysisManager requestedManager = manager;
		refreshWorker = new SwingWorker<>() {
			@Override
			protected AnalysisRunStatus doInBackground() {
				return statusSampler.apply(requestedManager);
			}

			@Override
			protected void done() {
				refreshWorker = null;
				if (disposed || !panel.isShowing()) {
					return;
				}
				if (requestedManager != manager) {
					refresh();
					return;
				}
				try {
					AnalysisRunStatus status = get();
					consecutiveFailures = 0;
					retryButton.setVisible(false);
					refreshTimer.setInitialDelay(BASE_REFRESH_DELAY_MS);
					refreshTimer.setDelay(BASE_REFRESH_DELAY_MS);
					workloads.setRows(status.workloads());
					String text = status.toSummaryString();
					if (!text.equals(report.getText())) {
						int start = report.getSelectionStart();
						int end = report.getSelectionEnd();
						report.setText(text);
						report.select(Math.min(start, text.length()), Math.min(end, text.length()));
					}
				}
				catch (ExecutionException e) {
					Throwable cause = e.getCause() == null ? e : e.getCause();
					Msg.error(this, "Unable to read analysis status", cause);
					handleSampleFailure();
				}
				catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
			}
		};
		refreshWorker.execute();
	}
	private static class WorkTableModel extends AbstractTableModel {
		private static final String[] COLUMNS = { "Analyzer or command", "Priority", "Queued",
			"Scheduled", "Returned true", "Returned false", "Failed", "Cancelled", "Execution (s)",
			"Pending added addresses", "Pending removed addresses", "Discovered added addresses",
			"Discovered removed addresses", "Continuations", "Last enqueue context" };
		private List<AnalysisRunStatus.Workload> rows = List.of();

		void setRows(List<AnalysisRunStatus.Workload> values) {
			if (!rows.equals(values)) {
				rows = values;
				fireTableDataChanged();
			}
		}

		@Override
		public int getColumnCount() { return COLUMNS.length; }

		@Override
		public int getRowCount() { return rows.size(); }

		@Override
		public String getColumnName(int column) { return COLUMNS[column]; }

		@Override
		public Class<?> getColumnClass(int column) {
			return switch (column) {
				case 0, 14 -> String.class;
				case 1, 2 -> Integer.class;
				case 8 -> Double.class;
				default -> Long.class;
			};
		}

		@Override
		public Object getValueAt(int rowIndex, int column) {
			var row = rows.get(rowIndex);
			return switch (column) {
				case 0 -> row.name();
				case 1 -> row.priority();
				case 2 -> row.queued();
				case 3 -> row.scheduled();
				case 4 -> row.returnedTrue();
				case 5 -> row.returnedFalse();
				case 6 -> row.failed();
				case 7 -> row.cancelled();
				case 8 -> row.elapsedNanos() / 1.0e9;
				case 9 -> row.pendingAddedAddresses() < 0 ? null : row.pendingAddedAddresses();
				case 10 -> row.pendingRemovedAddresses() < 0 ? null : row.pendingRemovedAddresses();
				case 11 -> row.discoveredAddedAddresses();
				case 12 -> row.discoveredRemovedAddresses();
				case 13 -> row.continuations();
				case 14 -> row.lastEnqueueContext();
				default -> throw new IndexOutOfBoundsException(column);
			};
		}
	}

}
