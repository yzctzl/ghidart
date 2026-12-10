/** Native Console actions for saved Dart facts and explicit-length characters. */
package ghidart.listing;

import com.google.gson.GsonBuilder;
import com.google.gson.JsonParser;
import docking.ActionContext;
import docking.action.DockingAction;
import docking.action.MenuData;
import ghidart.analysis.DartStartupAnalyzer;
import ghidart.analysis.DartValueAnalyzer;
import ghidart.datatype.DartLatin1DataType;
import ghidart.datatype.DartUtf16DataType;
import ghidart.importer.B4aImporter;
import ghidra.app.CorePluginPackage;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.services.ConsoleService;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import java.util.LinkedHashSet;

@PluginInfo(status = PluginStatus.RELEASED, packageName = CorePluginPackage.NAME, category = "Analysis",
    shortDescription = "Dart analysis and records", description = "Run scoped program/function tasks and browse saved Dart evidence.")
public final class DartViewsPlugin extends ProgramPlugin {
  private final DartObjectProvider objects;
  public DartViewsPlugin(PluginTool tool) {
    super(tool);
    objects = new DartObjectProvider(tool, getName());
    objects.setAnalyzeAction((program, address) -> openTask(DartAnalysisDialog.Task.FUNCTIONS,
        program, address, new ghidra.program.model.address.AddressSet()));
    taskAction("Analyze Program...", DartAnalysisDialog.Task.PROGRAM);
    taskAction("Analyze Functions...", DartAnalysisDialog.Task.FUNCTIONS);
    action("Browse Dart Records", false, () -> {
      Address address = currentLocation == null ? currentProgram.getImageBase() : currentLocation.getAddress();
      objects.show(currentProgram, address);
    });
    action("Analysis Status", false, this::showStatus);
    action("Settings...", false, () -> openTask(DartAnalysisDialog.Task.SETTINGS));
    advanced("Import b4a Boundaries Only...", false, () -> openTask(DartAnalysisDialog.Task.BOUNDARIES));
    advanced("Recover Functions from Machine Code...", true, () -> openTask(DartAnalysisDialog.Task.MACHINE));
    addAction("Import b4a Information...", new String[] {"Dart", "Advanced", "Program Stages", "Import b4a Information..."},
        false, false, () -> openTask(DartAnalysisDialog.Task.B4A));
    addAction("Refresh Snapshot Objects...", new String[] {"Dart", "Advanced", "Program Stages", "Refresh Snapshot Objects..."},
        false, false, () -> openTask(DartAnalysisDialog.Task.SNAPSHOT));
    advanced("Print Diagnostics...", true, this::printDiagnostics);
  }

  @Override
  protected void programActivated(Program program) {
    if (!"AARCH64:LE:64:dart".equals(program.getLanguageID().toString())) return;
    var viewer = tool.getService(ghidra.app.services.CodeViewerService.class);
    if (viewer == null) return;
    var model = viewer.getFormatManager().getCodeUnitFormat();
    for (int row = 0; row < model.getNumRows(); row++) {
      for (var field : model.getFactorys(row)) {
        if (field instanceof B4aAnnotationFieldFactory) return;
      }
    }
    int row = model.getNumRows();
    model.addRow(row);
    model.addFactory(new B4aAnnotationFieldFactory(), row, 0);
    model.getFactorys(row)[0].setWidth(900);
  }

  @Override
  protected void programClosed(Program program) {
    objects.clear(program);
  }

  @Override
  protected void dispose() {
    objects.clear();
    objects.removeFromTool();
    super.dispose();
  }

  private final java.util.Set<Program> running = java.util.concurrent.ConcurrentHashMap.newKeySet();

  private void taskAction(String name, DartAnalysisDialog.Task task) {
    action(name, false, () -> openTask(task));
  }

  private void action(String name, boolean needsLocation, Runnable show) {
    addAction(name, new String[] {"Dart", name}, needsLocation, true, show);
  }

  private void advanced(String name, boolean needsLocation, Runnable show) {
    addAction(name, new String[] {"Dart", "Advanced", name}, needsLocation, false, show);
  }

  /** Menu ellipses are presentation, not part of the persisted shortcut key.
   * Ghidra Options rejects consecutive '.' path delimiters in action names.
   */
  private static String actionName(String label) {
    return label.endsWith("...") ? label.substring(0, label.length() - 3) : label;
  }

  private void addAction(String name, String[] path, boolean needsLocation, boolean popup,
      Runnable run) {
    var action = new DockingAction(actionName(name), getName()) {
      @Override public boolean isEnabledForContext(ActionContext context) {
        return currentProgram != null
            && "AARCH64:LE:64:dart".equals(currentProgram.getLanguageID().toString())
            && (!needsLocation || currentLocation != null);
      }
      @Override public void actionPerformed(ActionContext context) { run.run(); }
    };
    action.setDescription(String.join(" > ", path));
    String group = path.length > 2 ? "40Advanced"
        : name.startsWith("Analyze") ? "10Analysis"
        : name.equals("Settings...") ? "30Settings" : "20Results";
    var menu = new MenuData(path, group);
    menu.setMenuSubGroup(name.contains("Program") ? "10" : "20");
    action.setMenuBarData(menu);
    if (popup) action.setPopupMenuData(new MenuData(menu));
    action.markHelpUnnecessary();
    tool.addAction(action);
  }

  private void openTask(DartAnalysisDialog.Task task) {
    Program program = currentProgram;
    if (program == null) return;
    Address location = currentLocation == null ? null : currentLocation.getAddress();
    var selection = currentSelection == null ? new ghidra.program.model.address.AddressSet()
        : new ghidra.program.model.address.AddressSet(currentSelection);
    openTask(task, program, location, selection);
  }

  private void openTask(DartAnalysisDialog.Task task, Program program, Address location,
      ghidra.program.model.address.AddressSet selection) {
    if (running.contains(program)
        || AutoAnalysisManager.getAnalysisManager(program).isAnalyzing()) {
      print("Dart: analysis is already running for this program. Wait or cancel it before starting another task.");
      return;
    }
    tool.showDialog(new DartAnalysisDialog(program, task, location, selection,
        entries -> runTask(program, task, entries)));
  }

  /** Execute an explicit task outside Swing's event thread. */
  private void runTask(Program program, DartAnalysisDialog.Task task,
      ghidra.program.model.address.AddressSet entries) {
    if (!running.add(program)) { print("Dart: this program already has a queued task."); return; }
    print("Dart: queued " + DartAnalysisDialog.title(task) + (task == DartAnalysisDialog.Task.FUNCTIONS
        ? " for " + entries.getNumAddresses() + " functions." : "."));
    tool.executeBackgroundCommand(new ghidra.framework.cmd.BackgroundCommand<Program>(
        DartAnalysisDialog.title(task), true, true, false) {
      @Override public boolean applyTo(Program target, ghidra.util.task.TaskMonitor monitor) {
        var log = new ghidra.app.util.importer.MessageLog();
        try {
          boolean ok;
          switch (task) {
            case PROGRAM -> ok = DartStartupAnalyzer.analyzeProgram(target, monitor, log);
            case FUNCTIONS -> ok = ghidart.analysis.DartAnalysisTasks.analyzeFunctions(target, entries, monitor, log);
            case B4A -> {
              var importer = new ghidart.importer.B4aImportAnalyzer();
              importer.optionsChanged(ghidart.analysis.DartAnalysisTasks.programOptions(target), target);
              ok = importer.added(target, target.getMemory(), monitor, log);
            }
            case SNAPSHOT -> {
              var snapshot = new ghidart.snapshot.DartSnapshotAnalyzer();
              snapshot.optionsChanged(ghidart.analysis.DartAnalysisTasks.programOptions(target), target);
              ok = snapshot.added(target, target.getMemory(), monitor, log);
            }
            case BOUNDARIES -> {
              var boundaries = new ghidart.importer.DartAotAnalyzer();
              boundaries.optionsChanged(ghidart.analysis.DartAnalysisTasks.programOptions(target), target);
              ok = boundaries.added(target, target.getMemory(), monitor, log);
            }
            case MACHINE -> {
              if (entries.isEmpty()) { print("Dart: select a confirmed executable code region first."); return false; }
              var functions = new ghidart.analysis.DartFunctionAnalyzer();
              functions.optionsChanged(target.getOptions(Program.ANALYSIS_PROPERTIES)
                  .getOptions(functions.getName()), target);
              ok = functions.added(target, entries, monitor, log);
            }
            default -> throw new IllegalStateException("Settings are not an analysis task");
          }
          if (log.hasMessages()) print(log.toString());
          print("Dart: " + DartAnalysisDialog.title(task) + (ok ? " completed. See stage messages for reused, partial or skipped results."
              : " did not complete; inspect the preceding messages."));
          ghidra.util.Swing.runLater(() -> {
            objects.refresh(target);
          });
          return ok;
        } catch (ghidra.util.exception.CancelledException e) {
          print("Dart: " + DartAnalysisDialog.title(task) + " cancelled. Inspect Analysis Status before relying on partial results.");
          return false;
        } catch (RuntimeException e) {
          print("Dart: " + DartAnalysisDialog.title(task) + " failed: " + e.getMessage());
          Msg.error(this, "Dart task failed", e);
          return false;
        } finally { running.remove(target); }
      }
    }, program);
  }

  private void print(String text) {
    var console = tool.getService(ConsoleService.class);
    if (console != null) console.println(text);
    else Msg.info(this, text);
  }

  /** Report persisted evidence, not an inferred percentage of analysis completion. */
  private void showStatus() {
    for (String line : analysisStatus(currentProgram,
        currentLocation == null ? null : currentLocation.getAddress())) print(line);
  }

  static java.util.List<String> analysisStatus(Program program, Address location) {
    var lines = new java.util.ArrayList<String>();
    var properties = program.getUsrPropertyManager();
    lines.add("Dart analysis — " + program.getDomainFile().getPathname());
    lines.add("Language: " + program.getLanguageID() + " " + program.getLanguage().getVersion()
        + "." + program.getLanguage().getMinorVersion() + "; compiler: " + program.getCompilerSpec().getCompilerSpecID());
    for (String[] entry : new String[][] {
        {"L1 boundary records", "ghidart.L1.functions"},
        {"L2 object/slot records", "ghidart.L2.objects.v1"},
        {"b4a retained records", B4aImporter.FACTS},
        {"b4a Code owner records", B4aImporter.CODE_FACTS},
        {"Value-use function records", "ghidart.machineValueUses.v1"}}) {
      var map = properties.getStringPropertyMap(entry[1]);
      lines.add(entry[0] + ": " + (map == null ? "not present" : map.getSize()));
    }
    String startup = DartStartupAnalyzer.status(program);
    if (!startup.isEmpty()) lines.add("Automatic boundary source: " + startup);
    String status = program.getOptions("ghidart.L2").getString("L2.status", "not run");
    lines.add("Latest L2 attempt: " + status + ". Existing records may predate this attempt.");
    var function = location == null ? null
        : program.getFunctionManager().getFunctionContaining(location);
    if (function != null) {
      lines.add("Current function: " + function.getName(true) + " @ " + function.getEntryPoint());
      String scope = DartNamespaces.scopeDescription(function);
      if (!scope.isEmpty()) lines.add(scope);
      lines.addAll(ghidart.snapshot.DartProgramFacts.functionIssues(program, function));
      lines.add("Physical prototype (" + function.getSignatureSource() + "): " + function.getPrototypeString(false, false));
      var uses = properties.getStringPropertyMap("ghidart.machineValueUses.v1");
      lines.add("Saved value analysis here: " + (uses != null && uses.hasProperty(function.getEntryPoint()) ? "present" : "not present"));
      if (function.getTags().stream().anyMatch(tag -> tag.getName().equals("Dart: incomplete CFG"))) {
        lines.add("Incomplete CFG: resolve the unknown flow before relying on inferred parameters.");
      }
    }
    if (B4aImporter.isImported(program)) {
      lines.add("b4a supplies imported semantics; Analyze Program also attempts the complementary snapshot graph.");
    } else if (properties.getStringPropertyMap("ghidart.L2.objects.v1") == null) {
      lines.add("Next: Dart > Analyze Program to import matching b4a information and read a supported snapshot.");
    }
    lines.add("Open the Decompiler on a function. For deeper ABI and type recovery, "
        + "use Dart > Analyze Functions; an empty selection means the current function, not the whole App.");
    lines.add("Browse: Namespaces for declarations; Library > PP / THR for instruction uses; "
        + "Defined Strings for characters; Dart > Browse Dart Records for relationships.");
    return java.util.List.copyOf(lines);
  }

  private LinkedHashSet<Address> locations() {
    var addresses = new LinkedHashSet<Address>();
    Address selected = currentLocation.getAddress();
    addresses.add(selected);
    var function = currentProgram.getFunctionManager().getFunctionContaining(selected);
    if (function != null) addresses.add(function.getEntryPoint());
    for (Address address : new LinkedHashSet<>(addresses)) {
      for (var edge : ghidart.snapshot.DartObjectGraph.from(currentProgram, address)) addresses.add(edge.getToAddress());
      for (var edge : ghidart.snapshot.DartObjectGraph.to(currentProgram, address)) addresses.add(edge.getFromAddress());
      for (var reference : currentProgram.getReferenceManager().getReferencesFrom(address)) {
        if (reference.isMemoryReference()) addresses.add(reference.getToAddress());
      }
    }
    return addresses;
  }

  private void printDiagnostics() {
    String[] choices = {"Raw records", "Function value uses", "Pool evidence", "Full characters"};
    String choice = docking.widgets.OptionDialog.showInputChoiceDialog(tool.getToolFrame(),
        "Dart Diagnostics", "Print to Console:", choices, choices[0],
        javax.swing.JOptionPane.PLAIN_MESSAGE);
    if (choice == null) return;
    switch (choice) {
      case "Raw records" -> showRecords();
      case "Function value uses" -> showUses();
      case "Pool evidence" -> explainPool();
      case "Full characters" -> showCharacters();
      default -> throw new IllegalArgumentException(choice);
    }
  }

  private void showRecords() {
    boolean found = false;
    var notes = currentProgram.getUsrPropertyManager().getStringPropertyMap(B4aImporter.ANNOTATIONS);
    String note = notes == null ? null : notes.getString(currentLocation.getAddress());
    if (note != null) { print(note); found = true; }
    var json = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
    var addresses = locations();
    for (String source : new String[] {"ghidart.L2.objects.v1", B4aImporter.FACTS}) {
      var facts = currentProgram.getUsrPropertyManager().getStringPropertyMap(source);
      if (facts == null) continue;
      for (Address address : addresses) {
        String record = facts.getString(address);
        if (record == null) continue;
        print(ghidart.snapshot.DartObjectGraph.describe(currentProgram, address) + " [" + source + "]\n" + json.toJson(JsonParser.parseString(record)));
        found = true;
      }
    }
    if (!found) print("No Dart record here. Select code, an object or a pool slot after L2/L3 analysis.");
  }

  private void explainPool() {
    Address site = currentLocation.getAddress();
    var evidence = ghidart.analysis.DartConstantPool.evidence(currentProgram, site);
    print("Dart pool evidence at " + site + ": " + evidence.explanation());
    if (evidence.slot() != null) {
      print("Slot: " + ghidart.snapshot.DartObjectGraph.describe(currentProgram, evidence.slot()));
      print("Use Dart > Browse Dart Records to follow the initial object and character payload.");
    }
    if (evidence.liftable()) {
      print("The load instruction must also support the native pool fixup. "
          + "Slot eligibility alone does not prove this value survives later code.");
    }
  }

  private void showUses() {
    var function = currentProgram.getFunctionManager().getFunctionContaining(currentLocation.getAddress());
    if (function == null) {
      print("Place the cursor inside a Dart function.");
      return;
    }
    var uses = DartValueAnalyzer.uses(currentProgram, function);
    var objects = DartValueAnalyzer.objectUses(currentProgram, function);
    var flows = DartValueAnalyzer.flows(currentProgram, function);
    var calls = DartValueAnalyzer.callInputs(currentProgram, function);
    var returns = DartValueAnalyzer.returnValues(currentProgram, function);
    if (uses.isEmpty() && objects.isEmpty() && flows.isEmpty() && calls.isEmpty() && returns.isEmpty())
      print("No saved uses. Run Dart > Analyze Functions on this function.");
    for (var use : uses) {
      String value = use.origin() == null ? "0x" + Long.toUnsignedString(use.value(), 16)
          : use.origin() + (use.value() < 0 ? " - 0x" : " + 0x")
              + Long.toUnsignedString(use.value() < 0 ? -use.value() : use.value(), 16);
      print(use.site() + "  " + use.kind() + "[" + use.input() + "]  " + use.width() + " bytes  " + value);
    }
    for (var use : objects) {
      var address = currentProgram.getAddressFactory().getAddress(use.declaration());
      String description = address == null ? use.declaration()
          : ghidart.snapshot.DartObjectGraph.describe(currentProgram, address);
      print(use.site() + "  " + use.kind() + "  " + description
          + (use.value().isEmpty() ? "" : " [" + (use.kind().equals("call-argument") ? "physical input " : "") + use.value() + "]"));
    }
    for (var call : calls) {
      print(call.site() + "  " + (call.input() < 0 ? "call target" : "physical input " + call.input())
          + "  " + call.width() + " bytes  " + call.expression());
      if (call.tree() != null) print("    Value: "
          + ghidart.snapshot.DartProgramFacts.valueExpression(currentProgram, function, call.tree()).get("display").getAsString());
      for (var source : call.sources()) print("    " + (source.conditional() ? "possible " : "")
          + source.kind() + " at " + source.site() + ": " + source.detail());
    }
    for (var returned : returns) {
      print(returned.site() + "  return " + returned.input() + "  "
          + returned.width() + " bytes  " + returned.expression());
      for (var source : returned.sources()) print("    " + (source.conditional() ? "possible " : "")
          + source.kind() + " at " + source.site() + ": " + source.detail());
    }
    for (var flow : flows) {
      print(flow.site() + "  store " + flow.width() + " bytes to " + flow.base()
          + " + 0x" + Long.toHexString(flow.offset()));
      for (var source : flow.sources()) print("    " + (source.conditional() ? "possible " : "") + source.kind() + " at " + source.site()
          + ": " + source.detail());
    }
  }

  private void showCharacters() {
    var payloads = new LinkedHashSet<Data>();
    for (Address address : locations()) {
      Data data = currentProgram.getListing().getDataContaining(address);
      if (data != null && (data.getDataType() instanceof DartLatin1DataType
          || data.getDataType() instanceof DartUtf16DataType)) payloads.add(data);
    }
    if (payloads.isEmpty()) print("No explicitly typed Dart character payload here or at its references.");
    for (var data : payloads) {
      if (!(data.getValue() instanceof String text)) continue;
      print(data.getAddress() + "  " + data.getDataType().getName() + "  " + data.getLength()
          + " bytes, " + text.length() + " code units");
      for (int start = 0; start < text.length(); start += 64) {
        var line = new StringBuilder();
        for (int i = start; i < Math.min(start + 64, text.length()); i++) {
          char unit = text.charAt(i);
          if (unit == '\\' || unit == '"') line.append('\\').append(unit);
          else if (unit >= 0x20 && unit <= 0x7e) line.append(unit);
          else line.append(String.format("\\u%04x", (int) unit));
        }
        print("  [" + start + "] \"" + line + "\"");
      }
    }
  }
}
