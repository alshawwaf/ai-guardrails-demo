// The API reference. Swagger UI is loaded by the template (static/vendor/swagger-ui).

const root = document.documentElement;
const followTheme = () => root.classList.toggle("dark-mode", root.dataset.theme !== "light");

export function init() {
  const container = document.getElementById("swagger-ui");
  const { SwaggerUIBundle } = window;
  if (!SwaggerUIBundle) throw new Error("Swagger UI did not load");
  followTheme();
  document.addEventListener("themechange", followTheme);
  SwaggerUIBundle({
    url: container.dataset.specUrl,
    domNode: container,
    deepLinking: true,
    validatorUrl: null, // the default sends the address of this app to validator.swagger.io
    presets: [SwaggerUIBundle.presets.apis],
    layout: "BaseLayout",
  });
}
