// The document contains all five steps in order. Only hide steps after the
// browser has wired up the optional controls.
const diagram = document.querySelector("#diagram");
const buttons = [...diagram.querySelectorAll(".map-node")];
const panels = buttons.map((button) => document.getElementById(button.getAttribute("aria-controls")));
const status = document.querySelector("#step-status");
const start = document.querySelector("#tour-start");
const next = document.querySelector("#tour-next");
const signing = panels.findIndex((panel) => panel?.id === "sign");
const nextLabels = ["Pair the agent", "See the access grant", "Continue to signing", "Simulate signature", "Restart walkthrough"];
let current = 0;

function selectStep(index, announce = true) {
  current = index;
  diagram.dataset.step = panels[index].id;
  buttons.forEach((button, step) => {
    button.setAttribute("aria-pressed", String(step === index));
    panels[step].hidden = step !== index;
  });
  next.textContent = nextLabels[index];
  if (announce) {
    status.textContent = `Step ${index + 1} of ${buttons.length}: ${panels[index].querySelector("h3").textContent}`;
  }
}

if (buttons.length === nextLabels.length && panels.every(Boolean) && signing >= 0) {
  buttons.forEach((button, index) => {
    button.addEventListener("click", () => selectStep(index));
  });
  start.addEventListener("click", () => {
    selectStep(0);
    buttons[0].focus();
  });
  next.addEventListener("click", () => selectStep((current + 1) % buttons.length));
  selectStep(signing, false);
  diagram.hidden = false;
  start.hidden = false;
  next.hidden = false;
  diagram.closest(".workbench").classList.add("enhanced");
}
