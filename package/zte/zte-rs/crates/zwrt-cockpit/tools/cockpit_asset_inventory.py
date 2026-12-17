# SPDX-License-Identifier: GPL-2.0-only
"""Shared names/media types for the production raw site and the legacy fixture embed."""

ASSET_SPECS = [
    ("INDEX_HTML", "/index.html", "index.html", "text/html; charset=utf-8"),
    ("DIAGNOSTICS_HTML", "/diagnostics.html", "diagnostics.html", "text/html; charset=utf-8"),
    ("OBSERVATIONS_HTML", "/observations.html", "observations.html", "text/html; charset=utf-8"),
    ("SETTINGS_HTML", "/settings.html", "settings.html", "text/html; charset=utf-8"),
    ("PRODUCT_HTML", "/product.html", "product.html", "text/html; charset=utf-8"),
    ("LOGIN_HTML", "/login.html", "login.html", "text/html; charset=utf-8"),
    ("MAINTENANCE_HTML", "/maintenance.html", "maintenance.html", "text/html; charset=utf-8"),
    ("UPGRADE_HTML", "/upgrade.html", "upgrade.html", "text/html; charset=utf-8"),
    ("RESCUE_HTML", "/rescue.html", "rescue.html", "text/html; charset=utf-8"),
    ("TRANSPORT_JS", "/transport.js", "transport.js", "application/javascript; charset=utf-8"),
    ("APP_CSS", "/app.css", "app.css", "text/css; charset=utf-8"),
    ("APP_JS", "/app.js", "app.js", "application/javascript; charset=utf-8"),
    ("REACT_HOME_JS", "/react-home.js", "react-home.js", "application/javascript; charset=utf-8"),
    ("REACT_RUNTIME_JS", "/react-runtime.js", "react-runtime.js", "application/javascript; charset=utf-8"),
    ("REACT_DIAGNOSTICS_JS", "/react-diagnostics.js", "react-diagnostics.js", "application/javascript; charset=utf-8"),
    ("REACT_SETTINGS_JS", "/react-settings.js", "react-settings.js", "application/javascript; charset=utf-8"),
    ("REACT_LOGIN_JS", "/react-login.js", "react-login.js", "application/javascript; charset=utf-8"),
    ("REACT_OPERATIONS_JS", "/react-operations.js", "react-operations.js", "application/javascript; charset=utf-8"),
    ("REACT_HOME_CSS", "/react-home.css", "react-home.css", "text/css; charset=utf-8"),
    ("LOGIN_CSS", "/login.css", "login.css", "text/css; charset=utf-8"),
    ("MANIFEST_JSON", "/manifest.json", "manifest.json", "application/manifest+json; charset=utf-8"),
    ("SW_JS", "/sw.js", "sw.js", "application/javascript; charset=utf-8"),
    ("ICON_SVG", "/icon.svg", "icon.svg", "image/svg+xml"),
]

HOME_ROUTES = {
    "/index.html", "/react-home.js", "/react-home.css",
    "/manifest.json", "/sw.js", "/icon.svg", "/react-runtime.js",
}
