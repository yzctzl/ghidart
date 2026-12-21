package ghidart.listing;

import docking.ActionContext;
import docking.WindowPosition;
import docking.action.DockingAction;
import docking.action.ToggleDockingAction;
import docking.action.ToolBarData;
import docking.widgets.tree.GTree;
import docking.widgets.tree.GTreeLazyNode;
import docking.widgets.tree.GTreeNode;
import docking.widgets.tree.support.GTreeSelectionEvent;
import generic.theme.GIcon;
import ghidart.target.DartTarget;
import ghidra.app.plugin.core.symboltree.nodes.FunctionSymbolNode;
import ghidra.app.services.DataTypeManagerService;
import ghidra.app.services.GoToService;
import ghidra.framework.plugintool.ComponentProviderAdapter;
import ghidra.framework.plugintool.PluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Category;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeComponent;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Program;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.program.model.symbol.SymbolType;
import ghidra.program.model.symbol.SymbolUtilities;
import ghidra.util.exception.NoValueException;
import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiConsumer;
import javax.swing.BorderFactory;
import javax.swing.Icon;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import resources.Icons;

/** Read-only dockable Dart namespace tree without Symbol Tree's Global/Namespaces wrapper.
 *
 * Exposes App / Packages / SDK / Runtime / Unresolved directly at the root with
 * lazy child loading, single-click navigation, Ghidra's native GTree filter bar,
 * and read-only Class Layout linkage to Ghidra's Data Type Manager.
 * Never mutates the program database.
 */
final class DartExplorerProvider extends ComponentProviderAdapter {
  private static final Icon CLASS_ICON = new GIcon("icon.plugin.symboltree.node.class");
  private static final Icon LABEL_ICON = new GIcon("icon.plugin.symboltree.node.code");
  private static final Icon STRUCT_ICON = new GIcon("icon.plugin.datatypes.structure");
  private static final Icon FUNCTION_ICON = FunctionSymbolNode.FUNCTION_ICON;
  private static final Icon FOLDER_OPEN = Icons.OPEN_FOLDER_ICON;
  private static final Icon FOLDER_CLOSED = Icons.CLOSED_FOLDER_ICON;

  private static final CategoryPath L2_ISOLATE = new CategoryPath("/Dart/L2/isolate");
  private static final CategoryPath L2_VM = new CategoryPath("/Dart/L2/vm");

  /** Core Flutter and Dart team support packages controlled by the "SDK" toggle. */
  private static final Set<String> FRAMEWORK_PACKAGES = Set.of(
      "flutter", "flutter_web_plugins", "sky_engine", "vector_math", "meta",
      "collection", "typed_data", "async", "characters", "material_color_utilities",
      "leak_tracker", "leak_tracker_flutter_testing", "flutter_test", "test_api",
      "matcher", "stack_trace", "source_span", "term_glyph", "string_scanner",
      "boolean_selector", "stream_channel", "fake_async", "clock");

  private final JPanel panel = new JPanel(new BorderLayout());
  private final GTree tree;
  private final JCheckBox showEmpty = new JCheckBox("Empty", false);
  private final JCheckBox showSdk = new JCheckBox("SDK", true);
  private final JCheckBox showSlots = new JCheckBox("PP/THR", false);
  private final JLabel status = new JLabel(" ");
  private ToggleDockingAction navigateOnSelect;
  private BiConsumer<Program, Address> inspectRecords;
  private Program program;
  private boolean dirty;
  private LayoutIndex layoutIndex;
  private long lastClickNavigatedSymbolId = -1;

  DartExplorerProvider(PluginTool tool, String owner) {
    super(tool, "Dart Explorer", owner);
    setDefaultWindowPosition(WindowPosition.LEFT);
    setIcon(FOLDER_CLOSED);
    panel.setPreferredSize(new Dimension(340, 560));

    tree = new GTree(new EmptyRootNode("No Dart program active"));
    tree.setRootVisible(false);
    tree.setShowsRootHandles(true);

    var filters = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
    filters.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
    showEmpty.setToolTipText("Show declaration-only classes and folders with no functions or labels");
    showSdk.setToolTipText("Show Dart SDK (dart:*) and core Flutter/Dart framework packages");
    showSlots.setToolTipText("Show Runtime::PP and Runtime::THR offset slot tables");
    showEmpty.addActionListener(e -> rebuild());
    showSdk.addActionListener(e -> rebuild());
    showSlots.addActionListener(e -> rebuild());
    filters.add(showEmpty);
    filters.add(showSdk);
    filters.add(showSlots);

    status.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
    panel.add(filters, BorderLayout.NORTH);
    panel.add(tree, BorderLayout.CENTER);
    panel.add(status, BorderLayout.SOUTH);

    tree.addMouseListener(new MouseAdapter() {
      @Override public void mouseClicked(MouseEvent event) {
        if (!SwingUtilities.isLeftMouseButton(event)) return;
        GTreeNode node = tree.getNodeForLocation(event.getX(), event.getY());
        if (!(node instanceof SymbolLeafNode leaf)) return;
        if (event.getClickCount() == 2) {
          navigateTo(leaf);
        } else if (event.getClickCount() == 1 && navigateOnSelect != null && navigateOnSelect.isSelected()) {
          // Clicking an already-selected leaf re-navigates if the user scrolled away in Listing.
          if (leaf.symbolId == lastClickNavigatedSymbolId) {
            navigateTo(leaf);
          }
          lastClickNavigatedSymbolId = leaf.symbolId;
        }
      }
    });
    tree.registerKeyboardAction(
        e -> navigateSelected(),
        KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0),
        JComponent.WHEN_ANCESTOR_OF_FOCUSED_COMPONENT);
    tree.addGTreeSelectionListener(e -> {
      updateStatus();
      contextChanged();
      if (e.getEventOrigin() == GTreeSelectionEvent.EventOrigin.USER_GENERATED
          && navigateOnSelect != null && navigateOnSelect.isSelected()) {
        var leaf = selectedLeaf();
        if (leaf != null) {
          lastClickNavigatedSymbolId = leaf.symbolId;
          navigateTo(leaf);
        } else {
          lastClickNavigatedSymbolId = -1;
        }
      }
    });

    addLocalActions();
    addToTool();
  }

  private void addLocalActions() {
    navigateOnSelect = new ToggleDockingAction("Navigate on Selection", getOwner()) {
      @Override public void actionPerformed(ActionContext context) {
        if (isSelected()) navigateSelected();
      }
    };
    navigateOnSelect.setSelected(true);
    navigateOnSelect.setToolBarData(new ToolBarData(Icons.NAVIGATE_ON_OUTGOING_EVENT_ICON, "10Nav"));
    navigateOnSelect.setDescription("Navigate Listing and Decompiler when selecting a Dart function or label");
    navigateOnSelect.markHelpUnnecessary();
    addLocalAction(navigateOnSelect);

    var refresh = new DockingAction("Refresh Dart Explorer", getOwner()) {
      @Override public void actionPerformed(ActionContext context) { rebuild(); }
      @Override public boolean isEnabledForContext(ActionContext context) { return program != null; }
    };
    refresh.setToolBarData(new ToolBarData(Icons.REFRESH_ICON, "20View"));
    refresh.setDescription("Reload Dart namespaces from the current program");
    refresh.markHelpUnnecessary();
    addLocalAction(refresh);

    var collapse = new DockingAction("Collapse All", getOwner()) {
      @Override public void actionPerformed(ActionContext context) {
        tree.collapseAll(tree.getModelRoot());
      }
      @Override public boolean isEnabledForContext(ActionContext context) { return program != null; }
    };
    collapse.setToolBarData(new ToolBarData(Icons.COLLAPSE_ALL_ICON, "20View"));
    collapse.setDescription("Collapse all expanded Dart tree nodes");
    collapse.markHelpUnnecessary();
    addLocalAction(collapse);

    var classLayout = new DockingAction("Show Class Layout", getOwner()) {
      @Override public void actionPerformed(ActionContext context) {
        Structure layout = selectedClassLayout();
        var service = tool.getService(DataTypeManagerService.class);
        if (service != null && layout != null) service.setDataTypeSelected(layout);
      }
      @Override public boolean isEnabledForContext(ActionContext context) {
        return program != null
            && tool.getService(DataTypeManagerService.class) != null
            && selectedClassLayout() != null;
      }
    };
    classLayout.setToolBarData(new ToolBarData(STRUCT_ICON, "30Inspect"));
    classLayout.setDescription("Highlight the selected Dart class structure in Data Type Manager");
    classLayout.markHelpUnnecessary();
    addLocalAction(classLayout);

    var records = new DockingAction("Inspect in Dart Records", getOwner()) {
      @Override public void actionPerformed(ActionContext context) {
        var leaf = selectedLeaf();
        if (leaf != null && program != null && inspectRecords != null) {
          inspectRecords.accept(program, leaf.address);
        }
      }
      @Override public boolean isEnabledForContext(ActionContext context) {
        return program != null && inspectRecords != null && selectedLeaf() != null;
      }
    };
    records.setToolBarData(new ToolBarData(Icons.INFO_ICON, "30Inspect"));
    records.setDescription("Open the selected Dart symbol in Dart Records");
    records.markHelpUnnecessary();
    addLocalAction(records);
  }

  void setInspectRecordsAction(BiConsumer<Program, Address> action) {
    this.inspectRecords = action;
  }

  @Override public JComponent getComponent() { return panel; }

  @Override public void componentShown() {
    if (dirty) rebuild();
  }

  void show(Program active) {
    setProgram(active);
    setVisible(true);
    if (dirty) rebuild();
  }

  /** Reveal, expand, and select a Dart class or namespace by qualified name
   * (e.g. {@code Packages::localsend_app::gen::strings.g.dart::AppLocale}).
   * Automatically relaxes filters that would otherwise hide the target scope.
   */
  boolean selectNamespace(Program active, String qualifiedName) {
    if (active == null || qualifiedName == null || qualifiedName.isBlank()) return false;
    show(active);
    if (program == null || program.isClosed()) return false;
    String[] parts = qualifiedName.split("::");
    var resolvedNames = new ArrayList<String>(parts.length + 1);
    resolvedNames.add("Dart");
    Namespace cursor = program.getGlobalNamespace();
    for (String part : parts) {
      if (part.isBlank()) continue;
      cursor = DartNamespaces.findNamespace(program, cursor, part);
      if (cursor == null) return false;
      resolvedNames.add(cursor.getName());
    }
    if (resolvedNames.size() <= 1) return false;

    boolean needRebuild = false;
    String top = resolvedNames.get(1);
    if ("SDK".equals(top) && !showSdk.isSelected()) {
      showSdk.setSelected(true);
      needRebuild = true;
    } else if ("Packages".equals(top) && resolvedNames.size() > 2
        && FRAMEWORK_PACKAGES.contains(resolvedNames.get(2)) && !showSdk.isSelected()) {
      showSdk.setSelected(true);
      needRebuild = true;
    } else if ("Runtime".equals(top) && resolvedNames.size() > 2
        && ("PP".equals(resolvedNames.get(2)) || "THR".equals(resolvedNames.get(2)))
        && !showSlots.isSelected()) {
      showSlots.setSelected(true);
      needRebuild = true;
    }
    if (!showEmpty.isSelected()
        && !ScopeNode.hasNavigableSymbols(program.getSymbolTable(), cursor, 0)) {
      showEmpty.setSelected(true);
      needRebuild = true;
    }
    if (needRebuild) rebuild();
    toFront();
    tree.setSelectedNodeByNamePath(resolvedNames.toArray(String[]::new));
    return true;
  }

  void setProgram(Program active) {
    Program next = active != null && DartTarget.supports(active) ? active : null;
    if (program == next) return;
    program = next;
    layoutIndex = null;
    lastClickNavigatedSymbolId = -1;
    dirty = true;
    if (isVisible()) rebuild();
    else if (program == null) clearView();
  }

  void refresh(Program updated) {
    if (program != updated) return;
    layoutIndex = null;
    dirty = true;
    if (isVisible()) rebuild();
  }

  void clear(Program closed) {
    if (program == closed) {
      program = null;
      layoutIndex = null;
      lastClickNavigatedSymbolId = -1;
      dirty = false;
      clearView();
    }
  }

  void disposeView() {
    program = null;
    layoutIndex = null;
    dirty = false;
    tree.dispose();
  }

  private void clearView() {
    setSubTitle("");
    status.setText(" ");
    tree.setRootNode(new EmptyRootNode("No Dart program active"));
  }

  private void rebuild() {
    dirty = false;
    layoutIndex = null;
    lastClickNavigatedSymbolId = -1;
    if (program == null || program.isClosed()) {
      clearView();
      return;
    }
    setSubTitle(program.getDomainFile().getPathname());
    layoutIndex = new LayoutIndex(program);
    var options = new FilterOptions(
        showEmpty.isSelected(),
        showSdk.isSelected(),
        showSlots.isSelected());
    tree.setRootNode(new ExplorerRootNode(program, options, layoutIndex));
    status.setText("Click a function or label to navigate; select a class to inspect its layout.");
  }

  private void navigateSelected() {
    navigateTo(selectedLeaf());
  }

  private SymbolLeafNode selectedLeaf() {
    var selected = tree.getSelectedNodes();
    if (selected.size() == 1 && selected.getFirst() instanceof SymbolLeafNode leaf) {
      return leaf;
    }
    return null;
  }

  private ScopeNode selectedClass() {
    var selected = tree.getSelectedNodes();
    if (selected.size() == 1 && selected.getFirst() instanceof ScopeNode scope && scope.isClass) {
      return scope;
    }
    return null;
  }

  private Structure selectedClassLayout() {
    var cls = selectedClass();
    if (cls == null || layoutIndex == null) return null;
    return layoutIndex.find(cls.symbolId, cls.name);
  }

  private void navigateTo(GTreeNode node) {
    if (!(node instanceof SymbolLeafNode leaf) || program == null || program.isClosed()) return;
    var go = tool.getService(GoToService.class);
    if (go != null) go.goTo(leaf.address, program);
  }

  private void updateStatus() {
    var selected = tree.getSelectedNodes();
    if (selected.size() != 1) {
      status.setText(" ");
      return;
    }
    GTreeNode node = selected.getFirst();
    if (node instanceof SymbolLeafNode leaf) {
      status.setText(leaf.qualifiedName + " @ " + leaf.address);
    } else if (node instanceof ScopeNode scope) {
      if (scope.isClass && layoutIndex != null) {
        status.setText(layoutIndex.statusSummary(scope.symbolId, scope.name, scope.qualifiedName));
      } else {
        status.setText(scope.qualifiedName);
      }
    } else {
      status.setText(" ");
    }
  }

  private record FilterOptions(boolean showEmpty, boolean showSdk, boolean showSlots) {}

  /** Lazy read-only lookup from Dart class symbol IDs to published /Dart/L2 structures. */
  private static final class LayoutIndex {
    private final Program program;
    private Map<Integer, Structure> byCid;

    LayoutIndex(Program program) {
      this.program = program;
    }

    Integer classId(long symbolId) {
      if (program.isClosed()) return null;
      var scopes = program.getUsrPropertyManager().getLongPropertyMap("ghidart.classScopes");
      if (scopes == null) return null;
      var other = program.getAddressFactory().getAddressSpace("OTHER");
      if (other == null) return null;
      var key = other.getAddress(0x61_0000_0000L + symbolId);
      if (!scopes.hasProperty(key)) return null;
      try {
        return (int) scopes.getLong(key);
      } catch (NoValueException e) {
        return null;
      }
    }

    Structure find(long symbolId, String className) {
      Integer cid = classId(symbolId);
      if (cid == null) return null;
      return findByCid(cid, className);
    }

    private Structure findByCid(int cid, String className) {
      if (program.isClosed()) return null;
      var dtm = program.getDataTypeManager();
      String clean = SymbolUtilities.replaceInvalidChars(className == null ? "anonymous" : className, true);
      if (clean.length() > 120) clean = clean.substring(0, 120);
      String directName = "CID_" + cid + "_" + clean;
      for (CategoryPath path : new CategoryPath[] {L2_ISOLATE, L2_VM}) {
        DataType dt = dtm.getDataType(path, directName);
        if (dt instanceof Structure s) return s;
      }
      if (byCid == null) buildFallbackIndex();
      return byCid.get(cid);
    }

    private void buildFallbackIndex() {
      byCid = new HashMap<>();
      if (program.isClosed()) return;
      var dtm = program.getDataTypeManager();
      for (CategoryPath path : new CategoryPath[] {L2_ISOLATE, L2_VM}) {
        Category cat = dtm.getCategory(path);
        if (cat == null) continue;
        for (DataType dt : cat.getDataTypes()) {
          if (!(dt instanceof Structure s)) continue;
          String name = dt.getName();
          if (!name.startsWith("CID_")) continue;
          int sep = name.indexOf('_', 4);
          if (sep <= 4) continue;
          try {
            int cid = Integer.parseInt(name.substring(4, sep));
            byCid.putIfAbsent(cid, s);
          } catch (NumberFormatException ignored) {
          }
        }
      }
    }

    String statusSummary(long symbolId, String className, String qualifiedName) {
      Integer cid = classId(symbolId);
      if (cid == null) return qualifiedName;
      Structure s = findByCid(cid, className);
      if (s == null) return qualifiedName + "  [CID " + cid + "]";
      int fieldCount = countNonHeaderFields(s);
      return qualifiedName + "  [CID " + cid + " · " + s.getLength() + "B · "
          + fieldCount + (fieldCount == 1 ? " field]" : " fields]");
    }

    String tooltip(long symbolId, String className, String qualifiedName) {
      Integer cid = classId(symbolId);
      if (cid == null) return "Class " + qualifiedName;
      Structure s = findByCid(cid, className);
      if (s == null) return "Class " + qualifiedName + " (CID " + cid + ")";
      var html = new StringBuilder("<html><b>").append(escape(qualifiedName)).append("</b><br>")
          .append("CID ").append(cid).append(" · ").append(s.getLength()).append(" bytes");
      DataTypeComponent[] comps = s.getDefinedComponents();
      int shown = 0;
      for (DataTypeComponent comp : comps) {
        if (shown >= 18) {
          html.append("<br>… (").append(comps.length - shown).append(" more; click Class Layout to view all)");
          break;
        }
        String fieldName = comp.getFieldName();
        if (fieldName == null || fieldName.isBlank()) fieldName = "field_0x" + Integer.toHexString(comp.getOffset());
        html.append("<br><code>+0x").append(Integer.toHexString(comp.getOffset())).append("</code> ")
            .append(escape(comp.getDataType().getDisplayName())).append(' ')
            .append(escape(fieldName));
        shown++;
      }
      return html.append("</html>").toString();
    }

    private static int countNonHeaderFields(Structure s) {
      int count = 0;
      for (DataTypeComponent comp : s.getDefinedComponents()) {
        if (comp.getOffset() >= 8) count++;
      }
      return count;
    }

    private static String escape(String text) {
      return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }
  }

  private static final class EmptyRootNode extends GTreeNode {
    private final String message;
    EmptyRootNode(String message) { this.message = message; }
    @Override public String getName() { return message; }
    @Override public Icon getIcon(boolean expanded) { return Icons.INFO_ICON; }
    @Override public String getToolTip() { return message; }
    @Override public boolean isLeaf() { return true; }
  }

  private static final class PlaceholderNode extends GTreeNode {
    private final String text;
    PlaceholderNode(String text) { this.text = text; }
    @Override public String getName() { return text; }
    @Override public Icon getIcon(boolean expanded) { return Icons.INFO_ICON; }
    @Override public String getToolTip() { return text; }
    @Override public boolean isLeaf() { return true; }
  }

  private static final class ExplorerRootNode extends GTreeLazyNode {
    private final Program program;
    private final FilterOptions options;
    private final LayoutIndex layouts;

    ExplorerRootNode(Program program, FilterOptions options, LayoutIndex layouts) {
      this.program = program;
      this.options = options;
      this.layouts = layouts;
    }

    @Override public String getName() { return "Dart"; }
    @Override public Icon getIcon(boolean expanded) { return expanded ? FOLDER_OPEN : FOLDER_CLOSED; }
    @Override public String getToolTip() { return "Dart symbol hierarchy"; }
    @Override public boolean isLeaf() { return false; }

    @Override
    protected List<GTreeNode> generateChildren() {
      var nodes = new ArrayList<GTreeNode>();
      if (program.isClosed()) return nodes;
      var global = program.getGlobalNamespace();
      for (String category : DartNamespaces.TOP_LEVEL_CATEGORIES) {
        if (!options.showSdk() && category.equals("SDK")) continue;
        Namespace ns = DartNamespaces.findNamespace(program, global, category);
        if (ns == null) continue;
        nodes.add(new ScopeNode(program, ns, category, category, false, true, options, layouts));
      }
      if (nodes.isEmpty()) {
        nodes.add(new PlaceholderNode("No Dart namespaces yet (run Dart > Analyze Program...)"));
      }
      return nodes;
    }
  }

  private static final class ScopeNode extends GTreeLazyNode {
    private final Program program;
    private final long symbolId;
    private final String name;
    private final String qualifiedName;
    private final boolean isClass;
    private final boolean topLevel;
    private final FilterOptions options;
    private final LayoutIndex layouts;

    ScopeNode(Program program, Namespace namespace, String name, String qualifiedName,
        boolean isClass, boolean topLevel, FilterOptions options, LayoutIndex layouts) {
      this.program = program;
      this.symbolId = namespace.getID();
      this.name = name;
      this.qualifiedName = qualifiedName;
      this.isClass = isClass;
      this.topLevel = topLevel;
      this.options = options;
      this.layouts = layouts;
    }

    @Override public String getName() { return name; }

    @Override
    public Icon getIcon(boolean expanded) {
      if (isClass) return CLASS_ICON;
      return expanded ? FOLDER_OPEN : FOLDER_CLOSED;
    }

    @Override
    public String getToolTip() {
      return isClass ? layouts.tooltip(symbolId, name, qualifiedName) : "Namespace " + qualifiedName;
    }

    @Override public boolean isLeaf() { return false; }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) return true;
      if (!(obj instanceof ScopeNode other)) return false;
      return symbolId == other.symbolId;
    }

    @Override
    public int hashCode() {
      return Long.hashCode(symbolId);
    }

    @Override
    protected List<GTreeNode> generateChildren() {
      var folders = new ArrayList<GTreeNode>();
      var classes = new ArrayList<GTreeNode>();
      var rawFunctions = new ArrayList<Symbol>();
      var rawLabels = new ArrayList<Symbol>();
      if (program.isClosed()) return folders;
      SymbolTable table = program.getSymbolTable();
      Symbol self = table.getSymbol(symbolId);
      if (self == null || !(self.getObject() instanceof Namespace owner)) return folders;

      boolean isPackagesRoot = topLevel && name.equals("Packages");
      boolean isRuntimeRoot = topLevel && name.equals("Runtime");
      for (var it = table.getSymbols(owner); it.hasNext();) {
        Symbol sym = it.next();
        SymbolType type = sym.getSymbolType();
        if (type == SymbolType.NAMESPACE && sym.getObject() instanceof Namespace child) {
          String childName = sym.getName();
          if (isPackagesRoot && !options.showSdk() && FRAMEWORK_PACKAGES.contains(childName)) continue;
          if (isRuntimeRoot && !options.showSlots() && (childName.equals("PP") || childName.equals("THR"))) continue;
          if (!options.showEmpty() && !hasNavigableSymbols(table, child, 0)) continue;
          folders.add(new ScopeNode(program, child, childName, qualifiedName + "::" + childName,
              false, false, options, layouts));
        } else if (type == SymbolType.CLASS && sym.getObject() instanceof Namespace child) {
          if (!options.showEmpty() && !hasNavigableSymbols(table, child, 0)) continue;
          String childName = sym.getName();
          classes.add(new ScopeNode(program, child, childName, qualifiedName + "::" + childName,
              true, false, options, layouts));
        } else if (type == SymbolType.FUNCTION) {
          rawFunctions.add(sym);
        } else if (type == SymbolType.LABEL) {
          rawLabels.add(sym);
        }
      }

      var functions = toLeafNodes(rawFunctions, true);
      var labels = toLeafNodes(rawLabels, false);

      Comparator<GTreeNode> byName = Comparator.comparing(GTreeNode::getName, NATURAL_ORDER);
      folders.sort(byName);
      classes.sort(byName);
      functions.sort(byName);
      labels.sort(byName);

      var all = new ArrayList<GTreeNode>(folders.size() + classes.size() + functions.size() + labels.size());
      all.addAll(folders);
      all.addAll(classes);
      all.addAll(functions);
      all.addAll(labels);
      return all;
    }

    private List<GTreeNode> toLeafNodes(List<Symbol> symbols, boolean isFunction) {
      var counts = new HashMap<String, Integer>();
      for (Symbol sym : symbols) counts.merge(sym.getName(), 1, Integer::sum);
      var nodes = new ArrayList<GTreeNode>(symbols.size());
      for (Symbol sym : symbols) {
        String rawName = sym.getName();
        String display = counts.get(rawName) > 1 ? rawName + " @ " + sym.getAddress() : rawName;
        nodes.add(new SymbolLeafNode(program, sym.getID(), display, qualifiedName + "::" + rawName,
            sym.getAddress(), isFunction));
      }
      return nodes;
    }

    private static boolean hasNavigableSymbols(SymbolTable table, Namespace namespace, int depth) {
      if (depth > 16) return true;
      for (var it = table.getSymbols(namespace); it.hasNext();) {
        Symbol sym = it.next();
        SymbolType type = sym.getSymbolType();
        if (type == SymbolType.FUNCTION || type == SymbolType.LABEL) return true;
        if ((type == SymbolType.NAMESPACE || type == SymbolType.CLASS)
            && sym.getObject() instanceof Namespace child
            && hasNavigableSymbols(table, child, depth + 1)) {
          return true;
        }
      }
      return false;
    }
  }

  private static final Comparator<String> NATURAL_ORDER = (a, b) -> {
    int ia = 0, ib = 0, la = a.length(), lb = b.length();
    while (ia < la && ib < lb) {
      char ca = a.charAt(ia), cb = b.charAt(ib);
      if (Character.isDigit(ca) && Character.isDigit(cb)) {
        int za = ia;
        while (za < la && a.charAt(za) == '0') za++;
        int ea = za;
        while (ea < la && Character.isDigit(a.charAt(ea))) ea++;
        int zb = ib;
        while (zb < lb && b.charAt(zb) == '0') zb++;
        int eb = zb;
        while (eb < lb && Character.isDigit(b.charAt(eb))) eb++;
        int lenDiff = Integer.compare(ea - za, eb - zb);
        if (lenDiff != 0) return lenDiff;
        for (int k = 0; k < ea - za; k++) {
          int d = Character.compare(a.charAt(za + k), b.charAt(zb + k));
          if (d != 0) return d;
        }
        int rawDiff = Integer.compare(ea - ia, eb - ib);
        if (rawDiff != 0) return rawDiff;
        ia = ea;
        ib = eb;
      } else {
        int d = Character.compare(Character.toLowerCase(ca), Character.toLowerCase(cb));
        if (d != 0) return d;
        ia++;
        ib++;
      }
    }
    return Integer.compare(la - ia, lb - ib);
  };

  private static final class SymbolLeafNode extends GTreeNode {
    private final Program program;
    private final long symbolId;
    private final String name;
    private final String qualifiedName;
    private final Address address;
    private final boolean isFunction;

    SymbolLeafNode(Program program, long symbolId, String name, String qualifiedName,
        Address address, boolean isFunction) {
      this.program = program;
      this.symbolId = symbolId;
      this.name = name;
      this.qualifiedName = qualifiedName;
      this.address = address;
      this.isFunction = isFunction;
    }

    @Override public String getName() { return name; }
    @Override public Icon getIcon(boolean expanded) { return isFunction ? FUNCTION_ICON : LABEL_ICON; }
    @Override public String getToolTip() {
      if (!isFunction && program != null && !program.isClosed()) {
        String slotSummary = DartSlotViews.summary(program, address);
        if (!slotSummary.isEmpty()) return slotSummary;
      }
      return (isFunction ? "Function " : "Label ") + qualifiedName + " @ " + address;
    }
    @Override public boolean isLeaf() { return true; }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) return true;
      if (!(obj instanceof SymbolLeafNode other)) return false;
      return symbolId == other.symbolId;
    }

    @Override
    public int hashCode() {
      return Long.hashCode(symbolId);
    }
  }
}
