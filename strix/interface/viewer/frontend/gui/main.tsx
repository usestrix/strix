import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { connect } from "./store";
import "./gui.css";

// Links in findings and agent text come from the scanned target: show them, never follow them.
// Without its href a link cannot be opened by middle click, context menu or dragging either.
for (const type of ["pointerover", "pointerdown", "focusin", "click", "auxclick"]) {
  document.addEventListener(
    type,
    (event) => {
      const link = event.target instanceof Element && event.target.closest("a");
      if (!link) return;
      link.removeAttribute("href");
      if (type.endsWith("click")) event.preventDefault();
    },
    true
  );
}
addEventListener("hashchange", () => location.reload());

connect();
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>
);
