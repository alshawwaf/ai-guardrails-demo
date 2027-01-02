// How a result looks as a piece of a bar, in HTML and in a chart.
//
// Stripes are for a step that failed: the drawn version of the dashed outline such a result has
// everywhere else, and what tells it from "detected", which has the same colour.

import { verdictInfo } from "../../domain/verdicts.js";

const SIZE = 8;

/** The classes of a piece of a bar, and of the same piece in a legend. */
export function partClass(id) {
  const info = verdictInfo(id);
  return ["dash-part", `tone-${info.tone}`, info.failed && "dash-part--failed", !info.known && "dash-part--unknown",
    id === "passed" && "dash-part--quiet"].filter(Boolean).join(" ");
}

/** Chart.js works out a colour for the bar under the pointer, and the bar disappears when it cannot
    read the browser's notation for a mixed colour. The tooltip says which bar it is. */
export const sameOnHover = (fill) => ({ backgroundColor: fill, hoverBackgroundColor: fill });

/** A striped fill for a canvas. */
export function hatched(color, background) {
  const tile = document.createElement("canvas");
  tile.width = tile.height = SIZE;
  const draw = tile.getContext("2d");
  draw.fillStyle = background;
  draw.fillRect(0, 0, SIZE, SIZE);
  draw.strokeStyle = color;
  draw.lineWidth = 3;
  draw.beginPath();
  for (const shift of [-SIZE, 0, SIZE]) {
    draw.moveTo(shift - 1, SIZE + 1);
    draw.lineTo(shift + SIZE + 1, -1);
  }
  draw.stroke();
  return draw.createPattern(tile, "repeat");
}
