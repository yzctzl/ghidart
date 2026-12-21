/** Native Console actions for saved Dart facts and explicit-length characters. */
package ghidart.listing;

import ghidart.target.DartTarget;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonParser;
import docking.ActionContext;
import docking.action.DockingAction;
import docking.action.MenuData;
import ghidart.analysis.DartAnalysisTasks;
import ghidart.analysis.DartAnalysisTasks.Task;
import ghidart.analysis.DartValueAnalyzer;
import ghidart.datatype.DartLatin1DataType;
import ghidart.datatype.DartUtf16DataType;
import ghidart.importer.B4aFacts;
import ghidart.snapshot.DartPoolValues;
import ghidra.app.CorePluginPackage;
import ghidra.app.context.NavigatableActionContext;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.plugin.core.decompile.DecompilerActionContext;
import ghidra.app.services.ConsoleService;
import ghidra.app.services.DataTypeManagerService;
import ghidra.app.services.GoToService;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.Structure;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.util.Msg;
import java.util.LinkedHashSet;
import java.util.List;

@PluginInfo(status = PluginStatus.RELEASED, packageName = CorePluginPackage.NAME, category = "Analysis",
    shortDescription = "Dart analysis and records", description = "Run scoped program/function tasks and browse saved Dart evidence.")
public final class DartViewsPlugin extends ProgramPlugin {
  private final DartObjectProvider objects;
  private final DartExplorerProvider explorer;
  public DartViewsPlugin(PluginTool tool) {
    super(tool);
    objects = new DartObjectProvider(tool, getName());
    objects.setAnalyzeAction((program, address) -> openTask(Task.FUNCTIONS,
        program, address, new ghidra.program.model.address.AddressSet()));
    explorer = new DartExplorerProvider(tool, getName());
    explorer.setInspectRecordsAction((program, address) -> objects.show(program, address));
    taskAction("Analyze Program...", Task.PROGRAM);
    taskAction("Analyze Functions...", Task.FUNCTIONS);
    addPoolNavigationActions();
    action("Dart Explorer", false, () -> explorer.show(currentProgram));
    addContextAction("Browse Dart Records", new String[] {"Dart", "Browse Dart Records"},
        "20Results", "20", true, true,
        ctx -> currentProgram != null && DartTarget.supports(currentProgram),
        ctx -> {
          Address address = contextAddress(ctx);
          if (address == null) address = currentProgram.getImageBase();
          objects.show(currentProgram, address);
        });
    action("Analysis Status", false, this::showStatus);
    action("Settings...", false, () -> openTask(Task.SETTINGS));
    advanced("Import b4a Boundaries Only...", false, () -> openTask(Task.BOUNDARIES));
    advanced("Recover Functions from Machine Code...", true, () -> openTask(Task.MACHINE));
    addAction("Import b4a Information...", new String[] {"Dart", "Advanced", "Program Stages", "Import b4a Information..."},
        false, false, () -> openTask(Task.B4A));
    addAction("Refresh Snapshot Objects...", new String[] {"Dart", "Advanced", "Program Stages", "Refresh Snapshot Objects..."},
        false, false, () -> openTask(Task.SNAPSHOT));
    advanced("Print Diagnostics...", true, this::printDiagnostics);
  }

  @Override
  protected void programActivated(Program program) {
    explorer.setProgram(program);
    if (!DartTarget.supports(program)) return;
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
    explorer.clear(program);
  }

  @Override
  protected void dispose() {
    objects.clear();
    objects.removeFromTool();
    explorer.disposeView();
    explorer.removeFromTool();
    super.dispose();
  }

  private final java.util.Set<Program> running = java.util.concurrent.ConcurrentHashMap.newKeySet();

  private void taskAction(String name, Task task) {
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
    String group = path.length > 2 ? "40Advanced"
        : name.startsWith("Analyze") ? "10Analysis"
        : name.equals("Settings...") ? "30Settings" : "20Results";
    String subGroup = name.contains("Program") ? "10" : "20";
    addContextAction(name, path, group, subGroup, true, popup,
        ctx -> currentProgram != null
            && DartTarget.supports(currentProgram)
            && (!needsLocation || currentLocation != null),
        ctx -> run.run());
  }

  private void addContextAction(String name, String[] path, String group, String subGroup,
      boolean menuBar, boolean popup,
      java.util.function.Predicate<ActionContext> enabled,
      java.util.function.Consumer<ActionContext> run) {
    var action = new DockingAction(actionName(name), getName()) {
      @Override public boolean isEnabledForContext(ActionContext context) {
        return enabled.test(context);
      }
      @Override public void actionPerformed(ActionContext context) { run.accept(context); }
    };
    action.setDescription(String.join(" > ", path));
    var menu = new MenuData(path, group);
    menu.setMenuSubGroup(subGroup);
    if (menuBar) action.setMenuBarData(menu);
    if (popup) action.setPopupMenuData(new MenuData(menu));
    action.markHelpUnnecessary();
    tool.addAction(action);
  }

  /** Context-aware PP navigation for both Decompiler (F5 CPOOLREF tokens) and Listing. */
  private void addPoolNavigationActions() {
    addContextAction("Go to Pool Target", new String[] {"Dart", "Go to Pool Target"},
        "15Navigate", "10", false, true,
        ctx -> {
          var info = resolvePoolContext(ctx);
          return info != null && (info.fileTarget() != null
              || !info.classesWithNamespace().isEmpty()
              || !info.classesWithLayout().isEmpty());
        },
        ctx -> {
          var info = resolvePoolContext(ctx);
          if (info == null) return;
          if (info.fileTarget() != null) {
            navigateTo(info.fileTarget());
            return;
          }
          var withNs = info.classesWithNamespace();
          if (!withNs.isEmpty()) {
            var chosen = chooseClass(withNs, "Locate Class in Dart Explorer");
            if (chosen != null) explorer.selectNamespace(currentProgram, chosen.qualifiedName());
            return;
          }
          var withLayout = info.classesWithLayout();
          if (!withLayout.isEmpty()) {
            var chosen = chooseClass(withLayout, "Open Class Data Type");
            if (chosen != null) selectClassLayout(chosen);
          }
        });

    addContextAction("Open Class Data Type", new String[] {"Dart", "Open Class Data Type"},
        "15Navigate", "20", false, true,
        ctx -> {
          if (tool.getService(DataTypeManagerService.class) == null) return false;
          var info = resolvePoolContext(ctx);
          return info != null && !info.classesWithLayout().isEmpty();
        },
        ctx -> {
          var info = resolvePoolContext(ctx);
          if (info == null) return;
          var chosen = chooseClass(info.classesWithLayout(), "Open Class Data Type");
          if (chosen != null) selectClassLayout(chosen);
        });

    addContextAction("Locate Class in Dart Explorer", new String[] {"Dart", "Locate Class in Dart Explorer"},
        "15Navigate", "30", false, true,
        ctx -> {
          var info = resolvePoolContext(ctx);
          return info != null && !info.classesWithNamespace().isEmpty();
        },
        ctx -> {
          var info = resolvePoolContext(ctx);
          if (info == null) return;
          var chosen = chooseClass(info.classesWithNamespace(), "Locate Class in Dart Explorer");
          if (chosen != null) explorer.selectNamespace(currentProgram, chosen.qualifiedName());
        });

    addContextAction("Go to PP Slot", new String[] {"Dart", "Go to PP Slot"},
        "15Navigate", "40", false, true,
        ctx -> {
          var info = resolvePoolContext(ctx);
          if (info == null || info.model() == null) return false;
          Address here = contextAddress(ctx);
          return here == null || !info.model().equals(here);
        },
        ctx -> {
          var info = resolvePoolContext(ctx);
          if (info != null && info.model() != null) navigateTo(info.model());
        });
  }

  private Address contextAddress(ActionContext context) {
    if (context instanceof DecompilerActionContext dctx) {
      ClangToken token = dctx.getTokenAtCursor();
      if (token != null) {
        var op = token.getPcodeOp();
        if (op != null && op.getSeqnum() != null && op.getSeqnum().getTarget() != null) {
          return op.getSeqnum().getTarget();
        }
        if (token.getMinAddress() != null) return token.getMinAddress();
      }
      if (dctx.getAddress() != null) return dctx.getAddress();
    } else if (context instanceof NavigatableActionContext nctx && nctx.getAddress() != null) {
      return nctx.getAddress();
    }
    return currentLocation == null ? null : currentLocation.getAddress();
  }

  private DartPoolValues.SlotInfo resolvePoolContext(ActionContext context) {
    if (currentProgram == null || !DartTarget.supports(currentProgram)) return null;
    if (context instanceof DecompilerActionContext dctx) {
      ClangToken token = dctx.getTokenAtCursor();
      if (token != null) {
        var op = token.getPcodeOp();
        if (op != null && op.getSeqnum() != null && op.getSeqnum().getTarget() != null) {
          var info = DartPoolValues.resolve(currentProgram, op.getSeqnum().getTarget());
          if (info != null) return info;
        }
        if (token.getMinAddress() != null) {
          var info = DartPoolValues.resolve(currentProgram, token.getMinAddress());
          if (info != null) return info;
        }
      }
      return dctx.getAddress() == null ? null : DartPoolValues.resolve(currentProgram, dctx.getAddress());
    }
    Address addr = contextAddress(context);
    return addr == null ? null : DartPoolValues.resolve(currentProgram, addr);
  }

  private DartPoolValues.ClassRef chooseClass(List<DartPoolValues.ClassRef> classes, String title) {
    if (classes == null || classes.isEmpty()) return null;
    if (classes.size() == 1) return classes.getFirst();
    var labels = new java.util.LinkedHashMap<String, DartPoolValues.ClassRef>();
    for (var cls : classes) {
      String label = cls.qualifiedName() != null ? cls.qualifiedName() : cls.shortName();
      if (labels.containsKey(label) && cls.typePath() != null) {
        label = label + " (" + cls.typePath() + ")";
      }
      labels.putIfAbsent(label, cls);
    }
    String[] choices = labels.keySet().toArray(String[]::new);
    String selected = docking.widgets.OptionDialog.showInputChoiceDialog(tool.getToolFrame(),
        title, "Select Dart class:", choices, choices[0], javax.swing.JOptionPane.PLAIN_MESSAGE);
    return selected == null ? null : labels.get(selected);
  }

  private void selectClassLayout(DartPoolValues.ClassRef cls) {
    if (cls == null || cls.typePath() == null || currentProgram == null) return;
    var service = tool.getService(DataTypeManagerService.class);
    if (service == null) return;
    var dt = currentProgram.getDataTypeManager().getDataType(cls.typePath());
    if (dt instanceof Structure s) service.setDataTypeSelected(s);
  }

  private void navigateTo(Address target) {
    if (target == null || currentProgram == null) return;
    var go = tool.getService(GoToService.class);
    if (go != null) go.goTo(target, currentProgram);
  }

  private void openTask(Task task) {
    Program program = currentProgram;
    if (program == null) return;
    Address location = currentLocation == null ? null : currentLocation.getAddress();
    var selection = currentSelection == null ? new ghidra.program.model.address.AddressSet()
        : new ghidra.program.model.address.AddressSet(currentSelection);
    openTask(task, program, location, selection);
  }

  private void openTask(Task task, Program program, Address location,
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
  private void runTask(Program program, Task task,
      ghidra.program.model.address.AddressSet entries) {
    if (!running.add(program)) { print("Dart: this program already has a queued task."); return; }
    print("Dart: queued " + task.title + (task == Task.FUNCTIONS
        ? " for " + entries.getNumAddresses() + " functions." : "."));
    tool.executeBackgroundCommand(new ghidra.framework.cmd.BackgroundCommand<Program>(
        task.title, true, true, false) {
      @Override public boolean applyTo(Program target, ghidra.util.task.TaskMonitor monitor) {
        var log = new ghidra.app.util.importer.MessageLog();
        try {
          boolean ok = DartAnalysisTasks.run(task, target, entries, monitor, log);
          if (log.hasMessages()) print(log.toString());
          print("Dart: " + task.title + (ok ? " completed. See stage messages for reused, partial or skipped results."
              : " did not complete; inspect the preceding messages."));
          ghidra.util.Swing.runLater(() -> {
            objects.refresh(target);
            explorer.refresh(target);
          });
          return ok;
        } catch (ghidra.util.exception.CancelledException e) {
          print("Dart: " + task.title + " cancelled. Inspect Analysis Status before relying on partial results.");
          return false;
        } catch (RuntimeException e) {
          print("Dart: " + task.title + " failed: " + e.getMessage());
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
    for (String line : DartAnalysisTasks.analysisStatus(currentProgram,
        currentLocation == null ? null : currentLocation.getAddress())) print(line);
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
    var notes = currentProgram.getUsrPropertyManager().getStringPropertyMap(B4aFacts.ANNOTATIONS);
    String note = notes == null ? null : notes.getString(currentLocation.getAddress());
    if (note != null) { print(note); found = true; }
    var json = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();
    var addresses = locations();
    for (String source : new String[] {ghidart.snapshot.DartObjectGraph.FACTS, B4aFacts.FACTS}) {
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
    var saved = DartValueAnalyzer.savedValues(currentProgram, function);
    var uses = saved.uses();
    var objects = DartValueAnalyzer.objectUses(currentProgram, function);
    var flows = saved.flows();
    var calls = saved.calls();
    var returns = saved.returns();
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
