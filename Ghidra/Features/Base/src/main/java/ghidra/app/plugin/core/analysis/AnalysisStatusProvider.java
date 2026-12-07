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
import java.awt.event.HierarchyEvent;
import java.util.concurrent.ExecutionException;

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

	private final JTextArea report = new JTextArea(12, 60);
	private final WorkTableModel workloads = new WorkTableModel();
	private final JPanel panel = new JPanel(new BorderLayout());
	private final Timer refreshTimer = new Timer(1000, e -> refresh());

	private Program program;
	private AutoAnalysisManager manager;
	private SwingWorker<AnalysisRunStatus, Void> refreshWorker;
	private boolean disposed;

	AnalysisStatusProvider(PluginTool tool, String owner) {
		super(tool, TITLE, owner);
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
		panel.add(tabs, BorderLayout.CENTER);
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
		tool.removeComponentProvider(this);
	}

	private void updateProgram(Program activeProgram) {
		if (disposed || activeProgram == program) {
			return;
		}
		program = activeProgram;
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

	private void refresh() {
		if (disposed || manager == null || refreshWorker != null || !panel.isShowing()) {
			return;
		}
		AutoAnalysisManager requestedManager = manager;
		refreshWorker = new SwingWorker<>() {
			@Override
			protected AnalysisRunStatus doInBackground() {
				return requestedManager.getRunStatus();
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
					Msg.error(this, "Unable to read analysis status", e.getCause());
					report.setText("Analysis status is unavailable.");
					refreshTimer.stop();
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
