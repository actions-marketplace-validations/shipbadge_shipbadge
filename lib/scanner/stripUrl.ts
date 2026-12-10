/**
 * A URL without its query string and fragment, which can carry session ids or tokens. Text that is
 * not a valid absolute URL is returned unchanged. Pure: used by the scanner and by the pages that
 * show reports.
 */
export function stripUrlQuery(value: string): string {
  try {
    const u = new URL(value);
    u.search = '';
    u.hash = '';
    return u.toString();
  } catch {
    return value;
  }
}

/** Remove the query string and fragment from every absolute http(s) URL inside a piece of text. */
export function stripUrlQueriesInText(text: string): string {
  return text.replace(/(https?:\/\/[^\s?#"'<>]+)[?#][^\s"'<>]*/gi, '$1');
}
