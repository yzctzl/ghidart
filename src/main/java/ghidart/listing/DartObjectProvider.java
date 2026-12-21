package ghidart.listing;

import com.google.gson.GsonBuilder;
import ghidra.framework.plugintool.ComponentProviderAdapter;
import ghidart.importer.B4aFacts;
import ghidart.snapshot.DartObjectGraph;
import ghidart.snapshot.DartPoolValues;
import ghidart.snapshot.DartProgramFacts;
import ghidra.app.services.GoToService;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import docking.WindowPosition;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayDeque;
import java.util.ArrayList;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JTextField;
import javax.swing.RowFilter;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.TableRowSorter;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.table.DefaultTableModel;

/** Browse database relationships without adding fake references to the Listing.
 *
 * Only the selected node and its immediate neighbours are loaded. Logical nodes
 * open here; file-backed nodes also navigate through Ghidra's ordinary Go To.
 * This is a view of the persistent graph, not another source of object facts.
 */
final class DartObjectProvider extends ComponentProviderAdapter {
  private final JPanel panel = new JPanel(new BorderLayout());
  private final JTextArea details = new JTextArea();
  private final JComboBox<String> view = new JComboBox<>(new String[] {
      "Overview", "Function entries", "Value chain", "PP / THR", "Characters", "Raw records"});
  private final JButton analyzeFunction = new JButton("Analyze Function...");
  private java.util.function.BiConsumer<Program, Address> analyze;
  private boolean rawRecords;
  private final JTextField filter = new JTextField(20);
  private final JLabel count = new JLabel();
  private final JButton back = new JButton("Back");
  private final JButton previous = new JButton("Previous");
  private final JButton next = new JButton("Next");
  private final JButton classLayout = new JButton("Class Layout");
  private ghidra.program.model.data.DataType selectedLayout;
  private static final int PAGE_SIZE = 200;
  private int page;
  private final JComboBox<DartProgramFacts.RelationKind> kind =
      new JComboBox<>(DartProgramFacts.RelationKind.values());
  private final JCheckBox group = new JCheckBox("Group functions");
  private DartProgramFacts.RelationPage pageResult;
  private final DefaultTableModel model = new DefaultTableModel(new String[] {"Relation", "Object / location"}, 0) {
    @Override public boolean isCellEditable(int row, int column) { return false; }
  };
  private final JTable table = new JTable(model) {
    @Override public String getToolTipText(MouseEvent event) {
      int row = rowAtPoint(event.getPoint()), column = columnAtPoint(event.getPoint());
      return row < 0 || column < 0 ? null : String.valueOf(getValueAt(row, column));
    }
  };
  private final ArrayList<Address> targets = new ArrayList<>();
  private final ArrayDeque<Address> history = new ArrayDeque<>();
  private Program program;
  private Address selected;

  DartObjectProvider(PluginTool tool, String owner) {
    super(tool, "Dart Records", owner);
    setDefaultWindowPosition(WindowPosition.RIGHT);
    panel.setPreferredSize(new Dimension(720, 560));
    details.setEditable(false);
    details.setLineWrap(true);
    details.setWrapStyleWord(true);
    table.setAutoCreateRowSorter(true);
    table.getColumnModel().getColumn(0).setPreferredWidth(180);
    table.getColumnModel().getColumn(1).setPreferredWidth(700);
    var split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(details), new JScrollPane(table));
    split.setResizeWeight(0.35);
    split.setDividerLocation(180);
    panel.add(split, BorderLayout.CENTER);
    back.setEnabled(false);
    back.addActionListener(event -> {
      if (!history.isEmpty()) display(program, history.pop(), false);
    });
    var controls = new JPanel(new BorderLayout(8, 0));
    var navigation = new JPanel();
    navigation.add(back);
    navigation.add(view);
    view.addActionListener(event -> {
      rawRecords = view.getSelectedIndex() == 5;
      kind.setSelectedItem(view.getSelectedIndex() == 1
          ? DartProgramFacts.RelationKind.ENTRY : DartProgramFacts.RelationKind.ALL);
      if (selected != null) { showDetails(); renderPage(); }
    });
    navigation.add(kind);
    navigation.add(group);
    kind.addActionListener(event -> { page = 0; if (selected != null) renderPage(); });
    group.addActionListener(event -> { page = 0; if (selected != null) renderPage(); });
    navigation.add(previous);
    navigation.add(next);
    previous.addActionListener(event -> { page--; renderPage(); });
    next.addActionListener(event -> { page++; renderPage(); });
    previous.setEnabled(false);
    next.setEnabled(false);
    controls.add(navigation, BorderLayout.NORTH);
    var search = new JPanel(new BorderLayout(6, 0));
    search.add(new JLabel("Filter page"), BorderLayout.WEST);
    search.add(filter, BorderLayout.CENTER);
    controls.add(search, BorderLayout.CENTER);
    filter.setToolTipText("Filter relationships and object/location names on this page");
    panel.add(controls, BorderLayout.NORTH);
    var footer = new JPanel(new BorderLayout(8, 0));
    footer.add(count, BorderLayout.CENTER);
    var actions = new JPanel();
    actions.add(analyzeFunction);
    actions.add(classLayout);
    footer.add(actions, BorderLayout.EAST);
    analyzeFunction.addActionListener(event -> {
      if (analyze != null && program != null && selected != null) analyze.accept(program, selected);
    });
    classLayout.setEnabled(false);
    classLayout.setToolTipText("Select this Class's decoded structure in Ghidra Data Types");
    classLayout.addActionListener(event -> {
      var service = tool.getService(ghidra.app.services.DataTypeManagerService.class);
      if (service != null && selectedLayout != null) service.setDataTypeSelected(selectedLayout);
    });
    panel.add(footer, BorderLayout.SOUTH);
    filter.getDocument().addDocumentListener(new DocumentListener() {
      public void insertUpdate(DocumentEvent event) { filterRows(); }
      public void removeUpdate(DocumentEvent event) { filterRows(); }
      public void changedUpdate(DocumentEvent event) { filterRows(); }
    });
    table.addMouseListener(new MouseAdapter() {
      @Override public void mouseClicked(MouseEvent event) {
        if (event.getClickCount() != 2 || table.getSelectedRow() < 0) return;
        Address target = targets.get(table.convertRowIndexToModel(table.getSelectedRow()));
        display(program, target, true);
        if (!DartObjectGraph.isIdentity(program, target)) {
          var go = tool.getService(GoToService.class);
          if (go != null) go.goTo(target, program);
        }
      }
    });
    addToTool();
  }

  void setAnalyzeAction(java.util.function.BiConsumer<Program, Address> action) { analyze = action; }

  void refresh(Program updated) {
    if (program == updated && selected != null && isVisible()) display(program, selected, false);
  }

  void showEntries(Program program, Address address) {
    display(program, address, true);
    view.setSelectedIndex(1);
    kind.setSelectedItem(DartProgramFacts.RelationKind.ENTRY);
    setVisible(true);
  }

  @Override public JComponent getComponent() { return panel; }

  void show(Program program, Address address) {
    kind.setSelectedItem(view.getSelectedIndex() == 1
        ? DartProgramFacts.RelationKind.ENTRY : DartProgramFacts.RelationKind.ALL);
    display(program, address, true);
    setVisible(true);
  }

  void clear(Program closed) {
    if (program == closed) clear();
  }

  void clear() {
    program = null;
    selected = null;
    selectedLayout = null;
    classLayout.setEnabled(false);
    analyzeFunction.setEnabled(false);
    history.clear();
    targets.clear();
    pageResult = null;
    model.setRowCount(0);
    details.setText("");
    previous.setEnabled(false);
    next.setEnabled(false);
    back.setEnabled(false);
    count.setText("");
    setSubTitle("");
  }

  private void display(Program nextProgram, Address address, boolean remember) {
    if (nextProgram == null) return;
    if (program != nextProgram) clear();
    if (remember && selected != null && !selected.equals(address)) {
      if (history.size() == 100) history.removeLast();
      history.push(selected);
    }
    program = nextProgram;
    selected = address;
    setSubTitle(program.getDomainFile().getPathname() + " — " + DartObjectGraph.describe(program, address));
    back.setEnabled(!history.isEmpty());
    page = 0;
    filter.setText("");
    showDetails();
    renderPage();
  }

  @SuppressWarnings("unchecked")
  private void filterRows() {
    var sorter = (TableRowSorter<DefaultTableModel>) table.getRowSorter();
    sorter.setRowFilter(filter.getText().isBlank() ? null
        : RowFilter.regexFilter("(?i)" + java.util.regex.Pattern.quote(filter.getText())));
    if (pageResult == null) return;
    count.setText(table.getRowCount() + " shown on page " + (page + 1) + " / "
        + Math.max(1, (pageResult.matched() + PAGE_SIZE - 1) / PAGE_SIZE)
        + "; " + pageResult.matched() + " matched / " + pageResult.total() + " relationships. Double-click to follow.");
    count.setToolTipText(pageResult.counts().toString());
  }

  /** Start with the selected value and its meaning; raw serialization remains optional. */
  private void showDetails() {
    selectedLayout = null;
    var text = new StringBuilder(DartObjectGraph.describe(program, selected)).append('\n');
    String scope = DartNamespaces.scopeDescription(program.getFunctionManager().getFunctionContaining(selected));
    if (!scope.isEmpty()) text.append(scope).append('\n');
    var data = program.getListing().getDefinedDataAt(selected);
    appendCharacters(text, data, view.getSelectedIndex() == 4);
    if (view.getSelectedIndex() == 3) {
      var evidence = ghidart.analysis.DartConstantPool.evidence(program, selected);
      text.append("Pool evidence: ").append(evidence.explanation()).append('\n');
      if (evidence.slot() != null) text.append("Pool slot: ")
          .append(DartObjectGraph.describe(program, evidence.slot())).append('\n');
    }
    for (String slot : DartSlotViews.at(program, selected)) text.append(slot).append('\n');
    var poolInfo = DartPoolValues.resolve(program, selected);
    if (poolInfo != null && !poolInfo.classesWithLayout().isEmpty()) {
      var type = program.getDataTypeManager().getDataType(poolInfo.classesWithLayout().getFirst().typePath());
      if (type instanceof ghidra.program.model.data.Structure) selectedLayout = type;
    }
    if (selectedLayout == null) {
      var instCls = DartPoolValues.instanceClass(program, selected);
      if (instCls != null && instCls.typePath() != null) {
        var type = program.getDataTypeManager().getDataType(instCls.typePath());
        if (type instanceof ghidra.program.model.data.Structure) selectedLayout = type;
      }
    }
    var decodedFields = DartPoolValues.decodedInstanceFields(program, selected);
    if (!decodedFields.isEmpty()) {
      text.append("Decoded const fields:\n");
      for (var field : decodedFields) {
        text.append("  +0x").append(Integer.toHexString(field.offset()))
            .append("  ").append(field.fieldName())
            .append(" = ").append(field.valueSummary()).append('\n');
      }
    }
    var function = program.getFunctionManager().getFunctionContaining(selected);
    analyzeFunction.setEnabled(function != null && analyze != null);
    if (function != null) {
      var saved = ghidart.analysis.DartValueAnalyzer.savedValues(program, function);
      if (saved.status() != ghidart.analysis.DartValueAnalyzer.ValueStatus.FULL) {
        text.append(saved.status().description).append(". Dart > Analyze Functions... prepares value sources.\n");
      }
      for (var call : saved.calls()) {
        if (view.getSelectedIndex() != 2 && !call.site().equals(selected.toString())) continue;
        text.append(call.site()).append("  ").append(call.input() < 0 ? "Call target: " : "Physical input " + call.input() + ": ")
            .append(call.expression()).append('\n');
        appendSources(text, program, call.sources());
        text.append("  Value: ").append(DartProgramFacts.valueExpression(program, function, call.tree()).get("display").getAsString()).append('\n');
      }
      for (var flow : saved.flows()) {
        if (view.getSelectedIndex() != 2 && !flow.site().equals(selected.toString())) continue;
        text.append("Write ").append(flow.width()).append(" bytes at ")
            .append(flow.base()).append(" + 0x").append(Long.toHexString(flow.offset())).append('\n');
        appendSources(text, program, flow.sources());
      }
      for (var returned : saved.returns()) {
        if (view.getSelectedIndex() != 2 && !returned.site().equals(selected.toString()) && !selected.equals(function.getEntryPoint())) continue;
        text.append("Return at ").append(returned.site()).append(": ")
            .append(returned.expression()).append('\n');
        appendSources(text, program, returned.sources());
      }
    }
    for (var value : DartProgramFacts.callTargets(program, selected)) {
      var target = value.getAsJsonObject();
      text.append(target.get("alternative").getAsBoolean() ? "Possible static call target: " : "Static call target: ")
          .append(target.get("description").getAsString())
          .append(" — ").append(target.get("returnState").getAsString()).append('\n');
      appendReturns(text, target, "  ");
    }
    var json = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
    var records = new ArrayList<>(DartProgramFacts.records(program, selected));
    var initial = DartProgramFacts.poolValues(program, selected);
    for (var record : initial) if (!records.contains(record)) records.add(record);
    for (var record : records) {
      if (initial.contains(record)) {
        text.append("\nInitial pool object — ")
            .append(DartObjectGraph.describe(program, record.address())).append('\n');
      }
      String source = record.source();
      var node = record.value();
      var layout = node.has("layout") && node.get("layout").isJsonObject()
          ? node.getAsJsonObject("layout") : null;
      if (layout != null && layout.has("typePath")) {
        var type = program.getDataTypeManager().getDataType(layout.get("typePath").getAsString());
        if (type instanceof ghidra.program.model.data.Structure) selectedLayout = type;
      }
      if (data == null && node.has("kind") && node.get("kind").getAsString().equals("String")) {
        int length = node.get("length").getAsInt();
        if (length == 0) text.append("Characters: \"\"; empty Dart String\n");
        else {
          Address payload = program.getAddressFactory().getAddress(node.get("payload").getAsString());
          var characters = payload == null ? null : program.getListing().getDefinedDataAt(payload);
          long expected = (long) length * (node.get("encoding").getAsString().equals("utf16le") ? 2 : 1);
          if (characters != null && characters.getLength() == expected) appendCharacters(text, characters, view.getSelectedIndex() == 4);
        }
      }
      text.append('\n').append(source.equals(B4aFacts.FACTS) ? "b4a export" : "Decoded AOT").append('\n');
      if (rawRecords) text.append(json.toJson(node)).append('\n');
      else {
        appendSummary(text, node, "");
        var refs = DartProgramFacts.referenceValues(program, record.address(), 0, 16);
        for (var value : refs.getAsJsonArray("rows")) {
          var row = value.getAsJsonObject();
          text.append("Reference[").append(row.get("position").getAsInt()).append("]: ")
              .append(row.has("integer") ? row.get("integer")
                  : row.has("description") ? row.get("description").getAsString() : "unresolved identity")
              .append('\n');
        }
        if (refs.get("nextOffset").getAsInt() >= 0) {
          text.append("… ").append(refs.get("total").getAsInt())
              .append(" serialized references; Raw records preserves their complete order.\n");
        }
      }
    }
    if (text.toString().indexOf("\n") == text.length() - 1) {
      text.append("Follow a relationship below for its decoded object or declaration.\n");
    }
    classLayout.setEnabled(selectedLayout != null
        && tool.getService(ghidra.app.services.DataTypeManagerService.class) != null);
    details.setText(text.toString());
    details.setCaretPosition(0);
  }

  private static void appendCharacters(StringBuilder text, ghidra.program.model.listing.Data data, boolean full) {
    if (data == null || !data.hasStringValue() || !(data.getValue() instanceof String value)) return;
    int end = value.offsetByCodePoints(0, full ? value.codePointCount(0, value.length()) : Math.min(1024, value.codePointCount(0, value.length())));
    text.append("Characters: ").append(new com.google.gson.Gson().toJson(value.substring(0, end)))
        .append(end < value.length() ? "… (select Characters to see the full payload)" : "").append('\n');
    text.append(data.getDataType().getName()).append("; ").append(data.getLength())
        .append(" bytes; ").append(value.length()).append(" UTF-16 code units\n");
  }

  private static void appendSummary(StringBuilder text, com.google.gson.JsonObject node, String section) {
    for (var entry : node.entrySet()) {
      String key = entry.getKey();
      var value = entry.getValue();
      if (value.isJsonPrimitive()) {
        // Relationship names below resolve these identities; do not present
        // internal reference numbers as though they were runtime addresses.
        if (key.endsWith("RefId") || key.equals("refId")) continue;
        String label = (section + key).replaceAll("([a-z0-9])([A-Z])", "$1 $2");
        String shown = value.isJsonPrimitive() && value.getAsJsonPrimitive().isString()
            ? value.getAsString() : value.toString();
        int end = shown.offsetByCodePoints(0, Math.min(240, shown.codePointCount(0, shown.length())));
        text.append(label).append(": ").append(shown, 0, end)
            .append(end < shown.length() ? "… (see Raw records)" : "").append('\n');
      } else if (java.util.Set.of("object", "layout", "declaration", "functionInfo").contains(key)
          && value.isJsonObject()) {
        appendSummary(text, value.getAsJsonObject(), key + " / ");
      }
    }
  }

  /** Resolve only one page. Shared null/types can have over 100,000 neighbours;
   * resolving every name and growing a sorted Swing model would stall the UI.
   * All edges remain navigable; pagination never discards database relations.
   */
  private void renderPage() {
    targets.clear();
    model.setRowCount(0);
    pageResult = DartProgramFacts.relations(program, selected,
        (DartProgramFacts.RelationKind) kind.getSelectedItem(), group.isSelected(), page * PAGE_SIZE, PAGE_SIZE);
    for (var row : pageResult.rows()) {
      Address target = row.target();
      targets.add(target);
      String description = DartObjectGraph.describe(program, target);
      var function = program.getFunctionManager().getFunctionContaining(target);
      if (function != null && !function.getEntryPoint().equals(target)) {
        description = target + " — " + function.getName(true) + " + 0x"
            + Long.toHexString(target.subtract(function.getEntryPoint()));
      }
      model.addRow(new Object[] {row.description(program), description});
    }
    previous.setEnabled(page > 0);
    next.setEnabled((page + 1) * PAGE_SIZE < pageResult.matched());
    filterRows();
  }
  private static void appendSources(StringBuilder text, Program program,
      java.util.List<ghidart.analysis.DartValueAnalyzer.ValueSource> sources) {
    for (var value : DartProgramFacts.valueSources(program, sources)) {
      var source = value.getAsJsonObject();
      text.append("  ").append(source.get("conditional").getAsBoolean() ? "possible " : "")
          .append(source.get("kind").getAsString()).append(" at ")
          .append(source.get("site").getAsString()).append(": ")
          .append(source.get("detail").getAsString()).append('\n');
      if (source.has("instructionObjects")) {
        for (var item : source.getAsJsonArray("instructionObjects")) {
          var object = item.getAsJsonObject();
          text.append("    Instruction ").append(object.get("kind").getAsString()).append(": ")
              .append(object.has("description") ? object.get("description").getAsString()
                  : object.get("declaration").getAsString()).append('\n');
        }
      }
      if (source.has("callTargets")) {
        for (var item : source.getAsJsonArray("callTargets")) {
          var target = item.getAsJsonObject();
          text.append(target.get("alternative").getAsBoolean() ? "    Possible static target: " : "    Static target: ")
              .append(target.get("description").getAsString())
              .append(" — ").append(target.get("returnState").getAsString()).append('\n');
          appendReturns(text, target, "      ");
        }
      }
    }
  }

  private static void appendReturns(StringBuilder text, com.google.gson.JsonObject target, String indent) {
    for (var returned : target.getAsJsonArray("returnValues")) {
      var value = returned.getAsJsonObject();
      text.append(indent).append(value.has("boundExpression") ? "Bound return: " : "Saved return: ")
          .append(value.has("boundExpression")
              ? value.getAsJsonObject("boundExpression").get("display").getAsString()
              : value.get("expression").getAsString()).append('\n');
      text.append(indent).append("  ").append(value.get("bindingState").getAsString()).append('\n');
    }
  }

}
