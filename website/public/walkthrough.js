// The document contains all five steps in order. Only hide steps after the
// browser has wired up the optional controls.
const controls = document.querySelector("#step-controls");
const buttons = [...controls.querySelectorAll("button")];
const panels = buttons.map((button) => document.getElementById(button.getAttribute("aria-controls")));
const status = document.querySelector("#step-status");

function selectStep(index, announce = true) {
  buttons.forEach((button, step) => {
    button.setAttribute("aria-pressed", String(step === index));
    panels[step].hidden = step !== index;
  });
  if (announce) {
    status.textContent = `Step ${index + 1} of ${buttons.length}: ${panels[index].querySelector("h3").textContent}`;
  }
}

if (buttons.length && panels.every(Boolean)) {
  buttons.forEach((button, index) => {
    button.addEventListener("click", () => selectStep(index));
  });
  selectStep(0, false);
  controls.hidden = false;
}
