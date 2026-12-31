// Pastes into an open console pane of either shipped page and returns what each paste or key sent over its socket.
//   out: the pane's output element, sock: its fake socket, nav: the page's navigator (its platform is set here)
"use strict";
module.exports = (out, sock, nav) => {
  const sent = [];
  sock.send = (d) => sent.push(d);
  const took = () => sent.splice(0);
  const fire = (type, ev) => {
    let prevented = false;
    (out.listeners[type] || []).forEach((f) => f(Object.assign({ preventDefault() { prevented = true; } }, ev)));
    return prevented;
  };
  const paste = (text) => { const prevented = fire("paste", { clipboardData: { getData: () => text } }); return { sent: took(), prevented }; };
  const prints = (text) => sock.onmessage({ data: new TextEncoder().encode(text) });
  const ctrlV = (platform) => { nav.platform = platform; const prevented = fire("keydown", { key: "v", ctrlKey: true }); return { sent: took(), prevented }; };
  const r = { plain: paste("a\r\nb\n"), empty: paste("") };
  prints("\x1b[?20"); prints("04h$ ");   // the prompt asks for bracketed paste, in two frames
  r.bracketed = paste("a\nb\x1b[201~c");
  prints("\x1b[?2004l");
  out.textContent = "$ \r\n";
  prints("ab"); prints("\b\b\b\x1b[7mabc\x1b[m");   // the shell redraws the line it was given, never past its start
  r.redrawn = out.textContent;
  r.off_again = paste("a");
  r.ctrl_v = ctrlV("Win32");
  r.ctrl_v_mac = ctrlV("MacIntel");
  fire("mousedown", { button: 2 });
  r.right_click = { editable: out.contentEditable, edit_prevented: fire("beforeinput", {}) };
  fire("keydown", { key: "Shift" });
  r.after_key = out.contentEditable;
  return r;
};
