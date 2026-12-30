// Writes the PDF reports as real files. The browser's print view can need more than
// a minute for thousands of table rows, because it lays out every page first.
(() => {
  // A4 landscape, in points.
  const PAGE_WIDTH = 842;
  const PAGE_HEIGHT = 595;
  const MARGIN = 34;
  const BOTTOM = MARGIN + 16; // Room for the page number.
  const WIDTH = PAGE_WIDTH - 2 * MARGIN;
  const PADDING = 3;
  const TABLE_SIZE = 7.5;
  const TABLE_LINE = 9;
  const DARK = "0.09 0.13 0.17";
  const COLORS = { red: "0.70 0.14 0.09", amber: "0.58 0.37 0.05", green: "0.09 0.38 0.24", grey: "0.32 0.40 0.48" };

  // Widths of the characters 32 to 126 in Helvetica and Helvetica Bold, in 1/1000 of the font size.
  // Every PDF reader has these fonts, so they are not stored in the file.
  const REGULAR = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556,
    556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722,
    778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556,
    556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584];
  const BOLD = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556,
    556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722,
    778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611,
    611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584];
  // The characters that WinAnsi, the encoding of these fonts, keeps at 128 to 159.
  const EXTRA = new Map([..."€\0‚ƒ„…†‡ˆ‰Š‹Œ\0Ž\0\0‘’“”•–—˜™š›œ\0žŸ"].map((character, index) => [character, 128 + index]));
  EXTRA.delete("\0");

  // Return the text with one character for each byte of the font encoding.
  function encode(value) {
    return String(value)
      .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]/g, "")
      .replace(/[\t\u2000-\u200a\u202f]/g, " ")
      .replace(/\r\n?/g, "\n")
      .replace(/[^\n\x20-\x7e\xa0-\xff]/gu, (character) => (EXTRA.has(character)
        ? String.fromCharCode(EXTRA.get(character))
        // The fonts lack this character. Its number is still exact, which "?" would not be.
        : `[U+${character.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}]`));
  }

  // Dates in the language of the browser, or in English if the fonts lack its letters.
  function localText(format) {
    const text = format(undefined);
    return encode(text).includes("[U+") ? format("en-GB") : text;
  }

  function characterWidth(code, widths) {
    if (code >= 32 && code <= 126) return widths[code - 32];
    // Only an estimate for accents, on the wide side so that text stays inside its cell.
    return code === 133 || code === 151 || code === 153 ? 1000 : 722;
  }

  // Split encoded text into lines. Long words, such as IPv6 addresses, are cut where the line is full.
  function wrap(text, width, size, widths) {
    const limit = (width * 1000) / size;
    const lines = [];
    for (const paragraph of text.split("\n")) {
      let start = 0;
      let space = -1;
      let used = 0;
      for (let index = 0; index < paragraph.length; index += 1) {
        const code = paragraph.charCodeAt(index);
        const wide = characterWidth(code, widths);
        if (used + wide > limit && index > start && code !== 32) {
          const end = space > start ? space : index;
          lines.push(paragraph.slice(start, end));
          start = space > start ? space + 1 : index;
          space = -1;
          used = 0;
          for (let position = start; position < index; position += 1) used += characterWidth(paragraph.charCodeAt(position), widths);
        }
        if (code === 32) space = index;
        used += wide;
      }
      lines.push(paragraph.slice(start));
    }
    return lines;
  }

  const escape = (text) => text.replace(/[\\()]/g, "\\$&");
  const number = (value) => String(Math.round(value * 100) / 100);
  // Text outside the pages, such as bookmarks, can hold any character.
  const unicode = (text) => `<FEFF${Array.from({ length: text.length }, (_, index) => text.charCodeAt(index).toString(16).padStart(4, "0")).join("")}>`;

  function toBytes(text) {
    const bytes = new Uint8Array(text.length);
    for (let index = 0; index < text.length; index += 1) bytes[index] = text.charCodeAt(index);
    return bytes;
  }

  async function deflate(bytes) {
    const stream = new Blob([bytes]).stream().pipeThrough(new CompressionStream("deflate"));
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  class PdfReport {
    constructor(title) {
      this.title = title;
      this.pages = [];
      this.bookmarks = [];
      this.wrapped = new Map();
      this.newPage();
      this.paragraph(title, { size: 18, bold: true });
    }

    newPage() {
      this.page = [];
      this.pages.push(this.page);
      this.y = PAGE_HEIGHT - MARGIN;
    }

    // y is the top of the line.
    line(text, x, y, size, bold = false, color = DARK) {
      if (text) this.page.push(`BT /${bold ? "B" : "R"} ${size} Tf ${color} rg ${number(x)} ${number(y - size)} Td (${escape(text)}) Tj ET`);
    }

    paragraph(text, { size = 9, bold = false, color = DARK } = {}) {
      for (const line of wrap(encode(text), WIDTH, size, bold ? BOLD : REGULAR)) {
        if (this.y - size * 1.35 < BOTTOM) this.newPage();
        this.line(line, MARGIN, this.y, size, bold, color);
        this.y -= size * 1.35;
      }
      this.y -= 4;
    }

    // Every heading is also a bookmark, so that a reader can jump to it.
    heading(text, level = 1) {
      // Not at the very bottom, away from the table that follows.
      if (this.y - 70 < BOTTOM) this.newPage();
      this.y -= level === 1 ? 10 : 4;
      this.bookmarks.push({ text, level, page: this.pages.length - 1, y: this.y + 4 });
      this.paragraph(text, { size: level === 1 ? 13 : 10, bold: true });
    }

    cellLines(text, width, bold) {
      // Rule names and addresses repeat a lot.
      const key = `${width}|${bold}|${text}`;
      let lines = this.wrapped.get(key);
      if (!lines) {
        lines = wrap(encode(text), width - 2 * PADDING, TABLE_SIZE, bold ? BOLD : REGULAR);
        this.wrapped.set(key, lines);
      }
      return lines;
    }

    // columns: [name, share of the width]. A cell is a text, or { text, color }.
    table(columns, rows) {
      const share = columns.reduce((sum, column) => sum + column[1], 0);
      const widths = columns.map((column) => (column[1] / share) * WIDTH);
      const left = widths.map((_, index) => MARGIN + widths.slice(0, index).reduce((sum, width) => sum + width, 0));
      const names = columns.map((column, index) => this.cellLines(column[0], widths[index], true));
      const headHeight = Math.max(...names.map((lines) => lines.length)) * TABLE_LINE + 2 * PADDING;
      const fullPage = Math.floor((PAGE_HEIGHT - MARGIN - headHeight - BOTTOM - 2 * PADDING) / TABLE_LINE);
      const head = () => {
        this.page.push(`0.93 0.95 0.97 rg ${MARGIN} ${number(this.y - headHeight)} ${WIDTH} ${headHeight} re f`);
        names.forEach((lines, column) => lines.forEach((line, index) => {
          this.line(line, left[column] + PADDING, this.y - PADDING - index * TABLE_LINE, TABLE_SIZE, true);
        }));
        this.y -= headHeight;
      };
      if (this.y - headHeight - TABLE_LINE - 2 * PADDING < BOTTOM) this.newPage();
      head();
      for (const row of rows) {
        const cells = row.map((cell, index) => {
          const { text, color } = cell !== null && typeof cell === "object" ? cell : { text: cell };
          return { lines: this.cellLines(String(text), widths[index], Boolean(color)), color };
        });
        const height = Math.max(...cells.map((cell) => cell.lines.length));
        let done = 0;
        while (done < height) {
          const room = Math.floor((this.y - BOTTOM - 2 * PADDING) / TABLE_LINE);
          // A row stays together, unless it is longer than a whole page.
          if (room < 1 || (height - done > room && height - done <= fullPage)) {
            this.newPage();
            head();
            continue;
          }
          const count = Math.min(room, height - done);
          cells.forEach(({ lines, color }, column) => {
            lines.slice(done, done + count).forEach((line, index) => {
              this.line(line, left[column] + PADDING, this.y - PADDING - index * TABLE_LINE, TABLE_SIZE, Boolean(color), COLORS[color]);
            });
          });
          this.y -= count * TABLE_LINE + 2 * PADDING;
          this.page.push(`0.84 0.87 0.89 RG 0.5 w ${MARGIN} ${number(this.y)} m ${PAGE_WIDTH - MARGIN} ${number(this.y)} l S`);
          done += count;
        }
      }
      this.y -= 10;
    }

    // Return the objects of the bookmark list. The first one is its root.
    outline(firstId, pageId) {
      const items = this.bookmarks.map((item, index) => ({ ...item, id: firstId + 1 + index, children: [] }));
      const root = { id: firstId, children: [] };
      let section = root;
      for (const item of items) {
        item.parent = item.level === 1 ? root : section;
        item.parent.children.push(item);
        if (item.level === 1) section = item;
      }
      const ends = ({ children }) => (children.length ? ` /First ${children[0].id} 0 R /Last ${children[children.length - 1].id} 0 R` : "");
      return [`<< /Type /Outlines${ends(root)} /Count ${root.children.length} >>`, ...items.map((item) => {
        const position = item.parent.children.indexOf(item);
        const beside = (name, other) => (other ? ` /${name} ${other.id} 0 R` : "");
        return `<< /Title ${unicode(item.text)} /Parent ${item.parent.id} 0 R${beside("Prev", item.parent.children[position - 1])}`
          + `${beside("Next", item.parent.children[position + 1])}${ends(item)}`
          // A negative count keeps the entries below it folded.
          + `${item.children.length ? ` /Count ${-item.children.length}` : ""} /Dest [${pageId(item.page)} 0 R /XYZ 0 ${number(item.y)} null] >>`;
      })];
    }

    async blob() {
      this.pages.forEach((page, index) => {
        this.page = page;
        this.line(encode(`${this.title} · Page ${index + 1} of ${this.pages.length}`), MARGIN, MARGIN + 4, 7.5, false, COLORS.grey);
      });
      const compress = typeof CompressionStream === "function";
      const streams = await Promise.all(this.pages.map((page) => {
        const bytes = toBytes(page.join("\n"));
        return compress ? deflate(bytes) : bytes;
      }));

      // 1 catalog, 2 page list, 3 and 4 fonts, 5 information, then two for each page, then the bookmarks.
      const pageId = (index) => 6 + index * 2;
      const outlineId = pageId(this.pages.length);
      const font = (name) => `<< /Type /Font /Subtype /Type1 /BaseFont /${name} /Encoding /WinAnsiEncoding >>`;
      const objects = [
        // /UseOutlines opens the file with the bookmarks beside the page.
        `<< /Type /Catalog /Pages 2 0 R${this.bookmarks.length ? ` /Outlines ${outlineId} 0 R /PageMode /UseOutlines` : ""} >>`,
        `<< /Type /Pages /Count ${this.pages.length} /Kids [${this.pages.map((_, index) => `${pageId(index)} 0 R`).join(" ")}]`
          + ` /MediaBox [0 0 ${PAGE_WIDTH} ${PAGE_HEIGHT}] /Resources << /Font << /R 3 0 R /B 4 0 R >> >> >>`,
        font("Helvetica"), font("Helvetica-Bold"),
        `<< /Title ${unicode(this.title)} /Producer (Snort GUI) >>`,
      ];
      streams.forEach((stream, index) => objects.push(
        `<< /Type /Page /Parent 2 0 R /Contents ${pageId(index) + 1} 0 R >>`,
        [`<< /Length ${stream.length}${compress ? " /Filter /FlateDecode" : ""} >>\nstream\n`, stream, "\nendstream"]));
      if (this.bookmarks.length) objects.push(...this.outline(outlineId, pageId));

      const parts = [];
      const offsets = [];
      let length = 0;
      const add = (part) => {
        const bytes = typeof part === "string" ? toBytes(part) : part;
        parts.push(bytes);
        length += bytes.length;
      };
      add("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n");
      objects.forEach((object, index) => {
        offsets.push(length);
        add(`${index + 1} 0 obj\n`);
        [object].flat().forEach(add);
        add("\nendobj\n");
      });
      const table = length;
      add(`xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.map((offset) => `${String(offset).padStart(10, "0")} 00000 n \n`).join("")}`
        + `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info 5 0 R >>\nstartxref\n${table}\n%%EOF\n`);
      return new Blob(parts, { type: "application/pdf" });
    }
  }

  // The name of the downloaded file. from and to are the chosen dates, such as "2026-12-01", or "" for all days.
  function reportFileName(name, from, to) {
    const today = new Date();
    const day = [today.getFullYear(), today.getMonth() + 1, today.getDate()].map((part) => String(part).padStart(2, "0")).join("-");
    if (from) return `${name}-${from}-to-${to || day}.pdf`;
    return to ? `${name}-until-${to}.pdf` : `${name}-${day}.pdf`;
  }

  // Run build, which returns { report, name, from, to }, and download its report.
  async function savePdf(button, build) {
    const label = button.textContent;
    button.disabled = true;
    button.textContent = "Making the PDF...";
    try {
      const { report, name, from = "", to = "" } = await build();
      const link = document.createElement("a");
      link.href = URL.createObjectURL(await report.blob());
      link.download = reportFileName(name, from, to);
      document.body.append(link);
      link.click();
      link.remove();
      // Later, because a phone can ask first whether to save the file.
      setTimeout(() => URL.revokeObjectURL(link.href), 60_000);
    } catch (error) {
      alert(`The report could not be made: ${error.message}`);
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  }

  Object.assign(window, { PdfReport, savePdf, localText });
})();
