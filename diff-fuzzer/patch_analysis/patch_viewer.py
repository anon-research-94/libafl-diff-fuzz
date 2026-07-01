"""
Side-by-side, scrollable pop-up for comparing two diffs/patches with tkinter.
The call blocks until the window is closed, so it drops cleanly into a loop:

    from patch_viewer import show_patch_comparison

    for expected, actual in mismatched_pairs:
        action = show_patch_comparison(expected, actual,
                              title_left="Expected",
                              title_right="Actual",
                              header="mismatch in foo.py")
        if action == "skip":
            break   # user wants to skip remaining comparisons
    # execution reaches here only after each window has been closed

`patch_left` / `patch_right` may be plain strings or unidiff objects
pr anything that str()s back into diff text.
"""

import tkinter as tk
from tkinter import ttk


# visual styles keyed by the kind of diff line
_TAG_STYLES = {
    "add":        {"foreground": "#22863a", "background": "#e6ffed"},
    "del":        {"foreground": "#b31d28", "background": "#ffeef0"},
    "hunk":       {"foreground": "#6f42c1"},
    "fileheader": {"foreground": "#005cc5"},
    "meta":       {"foreground": "#6a737d"},
}


def _line_tag(line):
    """pick a color tag for a single diff line"""
    if line.startswith(("+++", "---")):
        return "fileheader"
    if line.startswith("@@"):
        return "hunk"
    if line.startswith("+"):
        return "add"
    if line.startswith("-"):
        return "del"
    if line.startswith(("diff ", "index ", "new file", "deleted file",
                        "similarity ", "rename ", "old mode", "new mode")):
        return "meta"
    return None


def _fill(text_widget, content):
    """insert diff text into a Text widget line by line with coloring"""
    text_widget.configure(state="normal")
    text_widget.delete("1.0", "end")
    for line in str(content).splitlines():
        tag = _line_tag(line)
        text_widget.insert("end", line + "\n", tag or ())
    text_widget.configure(state="disabled")


def _make_pane(parent, title):
    """build one titled and horizontally-scrollable text pane"""
    frame = ttk.Frame(parent)
    frame.rowconfigure(1, weight=1)
    frame.columnconfigure(0, weight=1)

    ttk.Label(frame, text=title, anchor="w",
              font=("TkDefaultFont", 10, "bold")).grid(
        row=0, column=0, sticky="ew", padx=4, pady=(4, 2))

    text = tk.Text(frame, wrap="none", font="TkFixedFont",
                   width=60, height=30, borderwidth=0)
    text.grid(row=1, column=0, sticky="nsew")

    hbar = ttk.Scrollbar(frame, orient="horizontal", command=text.xview)
    hbar.grid(row=2, column=0, sticky="ew")
    text.configure(xscrollcommand=hbar.set)

    for name, style in _TAG_STYLES.items():
        text.tag_configure(name, **style)

    return frame, text


def show_patch_comparison(patch_left, patch_right, title_left="Patch A", title_right="Patch B", header=""):
    """
    Open a scrollable side-by-side view of two patches. Return string "next"
    or "skip" indicating if user wants to go to next patch comparison or skip
    the remaining comparisons, respectively.
    """

    root = tk.Tk()
    root.title(header or "Patch comparison")
    root.geometry("1100x700")
    root.minsize(500, 300)
    root.rowconfigure(1, weight=1)
    root.columnconfigure(0, weight=1)
 
    if header:
        ttk.Label(root, text=header, anchor="w",
                  font=("TkDefaultFont", 11, "bold")).grid(
            row=0, column=0, sticky="ew", padx=8, pady=(8, 0))
 
    body = ttk.Frame(root)
    body.grid(row=1, column=0, sticky="nsew", padx=8, pady=8)
    body.rowconfigure(0, weight=1)
    body.columnconfigure(0, weight=1)   # panes expand; scrollbar column fixed
 
    panes = ttk.PanedWindow(body, orient="horizontal")  # draggable divider
    panes.grid(row=0, column=0, sticky="nsew")
 
    left_frame, text_left = _make_pane(panes, title_left)
    right_frame, text_right = _make_pane(panes, title_right)
    panes.add(left_frame, weight=1)
    panes.add(right_frame, weight=1)
 
    # single vertical scrollbar drives both panes so they stay in lockstep
    vbar = ttk.Scrollbar(body, orient="vertical")
    vbar.grid(row=0, column=1, sticky="ns")
 
    def yview_both(*args):
        text_left.yview(*args)
        text_right.yview(*args)
 
    vbar.configure(command=yview_both)
    text_left.configure(yscrollcommand=vbar.set)
    text_right.configure(yscrollcommand=vbar.set)
 
    def on_wheel(event):
        # normalize wheel direction across Windows/macOS/Linux
        if event.num == 5 or event.delta < 0:
            step = 1
        elif event.num == 4 or event.delta > 0:
            step = -1
        else:
            step = 0
        text_left.yview_scroll(step, "units")
        text_right.yview_scroll(step, "units")
        return "break"
 
    for widget in (text_left, text_right):
        widget.bind("<MouseWheel>", on_wheel)   # Windows / macOS
        widget.bind("<Button-4>", on_wheel)     # Linux scroll up
        widget.bind("<Button-5>", on_wheel)     # Linux scroll down
 
    _fill(text_left, patch_left)
    _fill(text_right, patch_right)
 
    # record user intent; default to "next" so closing the window advances to next pair
    result = {"action": "next"}
 
    def finish(action):
        result["action"] = action
        root.destroy()
 
    button_row = ttk.Frame(root)
    button_row.grid(row=2, column=0, pady=(0, 8))
    ttk.Button(button_row, text="Skip remaining",
               command=lambda: finish("skip")).pack(side="left", padx=4)
    ttk.Button(button_row, text="Close/next",
               command=lambda: finish("next")).pack(side="left", padx=4)
 
    root.bind("<Escape>", lambda e: finish("next"))
    root.protocol("WM_DELETE_WINDOW", lambda: finish("next"))
 
    # center on screen
    root.update_idletasks()
    w, h = root.winfo_width(), root.winfo_height()
    x = (root.winfo_screenwidth() - w) // 2
    y = (root.winfo_screenheight() - h) // 2
    root.geometry(f"+{x}+{y}")
 
    root.focus_force()
    root.mainloop()
 
    return result["action"]


if __name__ == "__main__":
    # quick standalone demo
    a = (
        "--- a/example.py\n"
        "+++ b/example.py\n"
        "@@ -1,4 +1,4 @@\n"
        " def greet(name):\n"
        '-    print("Hello, " + name)\n'
        '+    print(f"Hello, {name}")\n'
        "     return None\n"
    )
    b = (
        "--- a/example.py\n"
        "+++ b/example.py\n"
        "@@ -1,4 +1,4 @@\n"
        " def greet(name):\n"
        '-    print("Hello, " + name)\n'
        '+    print(f"Hi there, {name}!")\n'
        "     return None\n"
    )
    action = show_patch_comparison(a, b, "Expected", "Actual", header="example.py - patches differ")
    print("user chose:", action)
