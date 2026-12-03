# Artwork and capture rights

The project logo SVG was AI-generated during release preparation. No exclusive copyright
or guaranteed copyright eligibility is asserted for that design. Any licensable upstream
rights are offered under the project MIT license. The original source-code copyright
notice in LICENSE is preserved; E. Habib is Mohamed Habib ElKateb's attribution.

Terminal captures contain actual synthetic guest observations and program text. No exclusive
rights are claimed in facts or third-party glyph designs. The captured text and the rendering
source are included. Published renders use DejaVu Sans Mono from the distribution-managed
fonts-dejavu-core package through Pillow; neither a font program nor a third-party binary is
bundled. These are rendered PTY captures, not production screenshots. See README.md here
for the commands and preserved exit codes. Regenerate using:

```sh
python3 docs/assets/render.py --output /tmp/vpsfortify-terminal-assets
```

Pillow and DejaVu are build/development dependencies and retain their respective licenses.
The core application uses the Python standard library and does not require them at runtime.
