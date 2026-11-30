# Keyboard

Everything works from the keyboard. **Ctrl+K → `keys`** lists every shortcut inside the app.

## Running and stepping

| Key | Action |
|---|---|
| F5 / ⇧F5 / F6 | start or continue / restart / pause |
| F7 / ⇧F7 / F8 | step into / step out / step over |
| F10 / ⇧F10 | next instruction / step instruction |
| Ctrl + any of those | the same, backwards (see [going backwards](going-backwards.md)) |
| Alt+[ / Alt+] | older / newer stop in the stop history |
| Alt+S / Alt+R | save point / go back to it |

## Panels and windows

| Key | Action |
|---|---|
| Ctrl+K | command palette |
| Alt+←→↑↓ or Alt+H J K L | move focus to the neighbouring panel or floating window |
| Alt+Z | zoom the focused panel |
| Esc | go back (a pinned function, zoom, history) or return focus to the console |
| Space | Disassembly: listing ⇄ control-flow graph |
| Alt+1 … Alt+9 | focus window N |
| Ctrl+\` | switch windows, like Alt+Tab (hold Ctrl, tap \`) |
| Alt+0 | window manager |
| Alt+M | minimize the focused window |
| Alt+W | close the focused window |
| Ctrl+⇧+arrows | snap the focused window to a side |

- Focus is shown by an accent border. Moving onto the Console focuses the terminal you see (Console or Program I/O), so you can type straight away.
- Inside a panel, PageUp/PageDown and the arrow keys scroll it.
- The focus keys take Alt+H/J/K/L from readline in the console, where they're rarely bound. The Alt+arrows do the same thing.

## Keys your browser may keep

A web page can't have every key. The app listens before the console does and cancels the browser's default where it's allowed to, but some keys never reach a page.

| Key | In the browser |
|---|---|
| Ctrl+W, Ctrl+T, Ctrl+N | never reach a page. That's why closing a window is **Alt+W** |
| Alt+1 … 9 | switch browser tabs on some setups. Use Ctrl+\` or Alt+0 instead |
| F7 | Firefox's caret browsing prompt |
| F6, F10 | the address bar / the menu bar in some browsers |
| F5, ⇧F5 | reload. Usually the app gets it; if not, the page reloads, reconnects, and the program stays where it was |
| Ctrl+K | the browser's search box. Pages can usually override it |

**Check your own browser:** Ctrl+K → `key check` opens a window where each shortcut turns green when the page receives it. Nothing runs while it's open. Every action is also in Ctrl+K and on the toolbar, so a lost key never blocks you.
