# Windows

Six panels are docked. Everything else (Variables, Heap map, the exploit script, plugins, …) opens as a floating window from **Ctrl+K**. A window grows out of the palette row, can be dragged, resized and snapped (Ctrl+⇧+arrows), and remembers its place per kind. Opening a window that's already open pulses the existing one.

| | How |
|---|---|
| **Minimize** | the `–` button in a window's title bar, or **Alt+M** for the focused window. It shrinks into the top bar's **Windows** button, which shows a dot while anything is minimized |
| **Window manager** | click the **Windows** button (it shows the count), or press **Alt+0**. A dropdown lists every window, minimized ones too, numbered like Alt+1–9 |
| **In the manager** | `↑`/`↓` (or Tab) select · `↵` open (restores if minimized) · `M` minimize/restore · `W` or `Del` close · `T` tile · `A` minimize all / restore all · `1`–`9` jump · `Esc` close. The mouse works too, with per-row minimize/close buttons and Minimize all / Tile / Close all |
| **Ctrl+\`** | works like Alt+Tab. Hold Ctrl and tap `` ` ``: the manager opens on your previous window, and each further `` ` `` moves on (with Shift, back). Release Ctrl to switch. A quick Ctrl+\` flips between your last two windows |
| **Alt+1–9** | focus window N, restoring it if it's minimized |
| **Alt+W** | close the focused window |
| **Tile** | arranges the visible windows in a grid over the dock |
| **Double-click a title bar** | fills the dock area with the window; double-click again to put it back |
| **After a reload or relaunch** | the windows you had open come back in the same places, minimized ones still minimized. The Key check window doesn't, because it captures keys |

- Minimized windows stop their work: Heap and Variables stop computing at each stop until you restore them. The exploit script keeps its text, because it's saved per binary.
- If your browser takes Alt+digits for its own tabs, use Ctrl+\` or Alt+0 instead. See [keyboard](keyboard.md#keys-your-browser-may-keep).
