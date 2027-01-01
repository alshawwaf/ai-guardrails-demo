// Fills of a chart.
//
// Stripes are for a step that failed: the drawn version of the dashed outline such a result has
// everywhere else, and what tells it from "detected", which has the same colour.

const SIZE = 8;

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
