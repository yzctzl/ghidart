package ghidart.listing;

import docking.DialogComponentProvider;
import ghidart.analysis.DartAnalysisTasks;
import ghidart.analysis.DartStartupAnalyzer;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Program;
import java.awt.BorderLayout;
import java.awt.GridLayout;
import java.util.function.Consumer;
import javax.swing.*;

/** Configure explicit tasks; opening this dialog never launches analysis.
 * Menu tasks use this dialog and persisted settings. Function scope is
 * captured from the invoking program, not from a later cursor or tab change.
 */
final class DartAnalysisDialog extends DialogComponentProvider {
  enum Task { PROGRAM, FUNCTIONS, SETTINGS, BOUNDARIES, MACHINE, B4A, SNAPSHOT }
  private final Program program;
  private final Task task;
  private final Address location;
  private final AddressSet selection;
  private final Consumer<AddressSet> start;
  private final JTextField b4a = new JTextField(42);
  private final JTextField parent = new JTextField(42);
  private final JCheckBox automatic = new JCheckBox("Analyze program automatically");
  private final JComboBox<String> scope = new JComboBox<>(new String[] {
      "Current function", "Selected functions", "All functions (explicit bulk analysis)"});
  private final JLabel count = new JLabel();
  private final JCheckBox abiOnly = new JCheckBox("Only recover ABI");
  private final JCheckBox recoverAbi = new JCheckBox("Update physical call contracts");
  private final JCheckBox poolNames = new JCheckBox("Name proved PP reads");
  private final JCheckBox threadNames = new JCheckBox("Name proved THR reads");
  private final JCheckBox heapNames = new JCheckBox("Name HBS expressions");
  private final JCheckBox shapes = new JCheckBox("Infer observed memory access shapes (not class layouts)");
  private final JSpinner timeout = new JSpinner(new SpinnerNumberModel(20, 1, 300, 1));
  private final JTextField seeds = new JTextField(42);
  private final JCheckBox scan = new JCheckBox("Scan unreferenced entry candidates", true);

  DartAnalysisDialog(Program program, Task task, Address location, AddressSetView selection,
      Consumer<AddressSet> start) {
    super(title(task), true);
    this.program = program;
    this.task = task;
    this.location = location;
    this.selection = selection == null ? new AddressSet() : new AddressSet(selection);
    this.start = start;
    int transaction = program.startTransaction("Load Dart analysis settings");
    try {
      var p = DartAnalysisTasks.programOptions(program);
      b4a.setText(p.getString("b4a.json path", ""));
      parent.setText(p.getString("Parent AOT file", ""));
      automatic.setSelected(program.getOptions(Program.ANALYSIS_PROPERTIES)
          .getBoolean(DartStartupAnalyzer.NAME, new DartStartupAnalyzer().getDefaultEnablement(program)));
      var f = DartAnalysisTasks.functionOptions(program);
      abiOnly.setSelected(f.getBoolean(DartAnalysisTasks.ABI_ONLY, false));
      recoverAbi.setSelected(f.getBoolean("Recover ABI before value analysis", true));
      poolNames.setSelected(f.getBoolean("Name L2 pool values", true));
      threadNames.setSelected(f.getBoolean("Name THR values", true));
      heapNames.setSelected(f.getBoolean("Name heap-base expressions", false));
      shapes.setSelected(f.getBoolean("Infer observed memory shapes", false));
      timeout.setValue(Math.max(1, Math.min(300, f.getInt("Decompiler timeout (seconds)", 20))));
      var m = program.getOptions(Program.ANALYSIS_PROPERTIES).getOptions("Dart Machine Code Functions");
      seeds.setText(m.getString("Confirmed entry addresses", ""));
      scan.setSelected(m.getBoolean("Scan unreferenced entries", true));
    } finally { program.endTransaction(transaction, true); }
    var body = new JPanel(new BorderLayout(8, 8));
    body.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
    if (task == Task.SETTINGS) {
      var tabs = new JTabbedPane();
      tabs.addTab("Program", programPanel());
      tabs.addTab("Functions", functionPanel(false));
      body.add(tabs);
    } else if (task == Task.FUNCTIONS) body.add(functionPanel(true));
    else if (task == Task.MACHINE) {
      var fields = fields();
      fields.add(new JLabel("Only the selected executable region is scanned; no whole-program fallback."));
      fields.add(new JLabel(this.selection.isEmpty() ? "No region selected." : this.selection.getNumAddresses() + " selected bytes"));
      fields.add(new JLabel("Confirmed entry addresses (hex, spaces or commas)"));
      fields.add(seeds);
      fields.add(scan);
      body.add(fields);
    } else body.add(programPanel());
    addWorkPanel(body);
    addOKButton();
    addCancelButton();
    setOkButtonText(task == Task.SETTINGS ? "Save" : "Run");
    setMinimumSize(650, 300);
    scope.setSelectedIndex(this.selection.isEmpty() ? 0 : 1);
    scope.addActionListener(event -> updateScope());
    abiOnly.addActionListener(event -> updateControls());
    recoverAbi.addActionListener(event -> updateControls());
    updateControls();
    updateScope();
  }

  static String title(Task task) {
    return switch (task) {
      case PROGRAM -> "Analyze Dart Program";
      case FUNCTIONS -> "Analyze Dart Functions";
      case SETTINGS -> "Dart Analysis Settings";
      case BOUNDARIES -> "Import b4a Boundaries Only";
      case MACHINE -> "Recover Functions from Machine Code";
      case B4A -> "Import b4a Information";
      case SNAPSHOT -> "Refresh Snapshot Objects";
    };
  }

  private static JPanel fields() { return new JPanel(new GridLayout(0, 1, 4, 5)); }

  private JPanel fileRow(JTextField field) {
    var row = new JPanel(new BorderLayout(6, 0));
    row.add(field, BorderLayout.CENTER);
    var browse = new JButton("Browse...");
    browse.addActionListener(event -> {
      var chooser = new JFileChooser();
      if (!field.getText().isBlank()) chooser.setSelectedFile(new java.io.File(field.getText()));
      if (chooser.showOpenDialog(row) == JFileChooser.APPROVE_OPTION)
        field.setText(chooser.getSelectedFile().getAbsolutePath());
    });
    row.add(browse, BorderLayout.EAST);
    return row;
  }

  private JPanel programPanel() {
    var fields = fields();
    fields.add(new JLabel(switch (task) {
      case BOUNDARIES -> "Whole program: import boundaries only, not complete b4a semantics.";
      case B4A -> "Whole program: import b4a information; keep the existing snapshot graph.";
      case SNAPSHOT -> "Whole program: refresh snapshot objects and preserve existing b4a information.";
      default -> "Whole program: b4a information + snapshot objects; bounded machine-code fallback.";
    }));
    fields.add(automatic);
    fields.add(new JLabel("b4a.json file (empty: discover beside the input binary)"));
    fields.add(fileRow(b4a));
    fields.add(new JLabel("Parent AOT binary for a loading unit (empty: automatic)"));
    fields.add(fileRow(parent));
    fields.add(new JLabel("Existing valid stages and user edits are preserved. Function decompilation is separate."));
    return fields;
  }

  private JPanel functionPanel(boolean withScope) {
    var fields = fields();
    if (withScope) {
      fields.add(scope);
      fields.add(count);
      fields.add(new JLabel("Callee contracts and return summaries are prepared in a bounded neighbourhood."));
    }
    fields.add(abiOnly);
    fields.add(recoverAbi);
    var time = new JPanel();
    time.add(new JLabel("Decompiler timeout per function (seconds)"));
    time.add(timeout);
    fields.add(time);
    fields.add(poolNames);
    fields.add(threadNames);
    fields.add(heapNames);
    fields.add(shapes);
    return fields;
  }

  private void updateControls() {
    boolean values = !abiOnly.isSelected();
    recoverAbi.setEnabled(values);
    timeout.setEnabled(values);
    poolNames.setEnabled(values);
    threadNames.setEnabled(values);
    heapNames.setEnabled(values);
    shapes.setEnabled(!values || recoverAbi.isSelected());
  }

  private AddressSet entries() {
    return DartAnalysisTasks.functionEntries(program,
        scope.getSelectedIndex() == 1 ? selection : null, location, scope.getSelectedIndex() == 2);
  }

  private void updateScope() {
    if (task == Task.FUNCTIONS) {
      long functions = entries().getNumAddresses();
      count.setText(functions + " requested functions" + (scope.getSelectedIndex() == 2
          ? "; this can decompile the entire application." : ""));
      setOkEnabled(functions != 0);
    } else if (task == Task.MACHINE) setOkEnabled(!selection.isEmpty());
  }

  @Override protected void okCallback() {
    if (task == Task.FUNCTIONS && entries().isEmpty()) {
      setStatusText("Select a function or an address range containing functions.");
      return;
    }
    if (task == Task.BOUNDARIES && b4a.getText().isBlank()) {
      // Empty still permits the same automatic sidecar discovery as full import.
      setStatusText("Looking for b4a.json beside the input binary.");
    }
    int transaction = program.startTransaction("Configure Dart analysis");
    try {
      if (task != Task.FUNCTIONS && task != Task.MACHINE) {
        var p = DartAnalysisTasks.programOptions(program);
        p.setString("b4a.json path", b4a.getText().trim());
        p.setString("Parent AOT file", parent.getText().trim());
        program.getOptions(Program.ANALYSIS_PROPERTIES).setBoolean(DartStartupAnalyzer.NAME, automatic.isSelected());
      }
      if (task == Task.FUNCTIONS || task == Task.SETTINGS) {
        var f = DartAnalysisTasks.functionOptions(program);
        f.setBoolean(DartAnalysisTasks.ABI_ONLY, abiOnly.isSelected());
        f.setBoolean("Recover ABI before value analysis", recoverAbi.isSelected());
        f.setInt("Decompiler timeout (seconds)", (Integer) timeout.getValue());
        f.setBoolean("Name L2 pool values", poolNames.isSelected());
        f.setBoolean("Name THR values", threadNames.isSelected());
        f.setBoolean("Name heap-base expressions", heapNames.isSelected());
        f.setBoolean("Infer observed memory shapes", shapes.isSelected());
      }
      if (task == Task.MACHINE) {
        var m = program.getOptions(Program.ANALYSIS_PROPERTIES).getOptions("Dart Machine Code Functions");
        m.setString("Confirmed entry addresses", seeds.getText().trim());
        m.setBoolean("Scan unreferenced entries", scan.isSelected());
      }
    } finally { program.endTransaction(transaction, true); }
    var target = task == Task.FUNCTIONS ? entries() : new AddressSet(selection);
    close();
    if (task != Task.SETTINGS) start.accept(target);
  }
}
