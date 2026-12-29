# PRAETOR 2.2.0 — what changes for you

2.1.0 was not published. Its changes come with 2.2.0.

2.2.0 scans faster. Worker processes can run `secrets` and `aisec`.
With `--new-since`, a file that is equal in both folders is scanned one time by those engines.
The report uses `schema_version` 5.4. `meta.scope.not_read_in_full` names files that were not read in full.
Findings that were missed before are reported now, so a gate can newly fail.

`CHANGELOG.md` has the full list. This page has the short form.

There is no setting to change. A gate can newly fail when a file has a hidden line end, an odd Python source encoding, or a `#!` line that does not name Python. Then look at the finding. A finding in a comment, a docstring or a quotation can make a gate fail too.

- `--jobs 1` is the way back to one process.
- In a file with a line end that our line count does not know (a lone carriage return that is not the last character, U+2028, U+2029, U+0085), with `--honor-inline-ignores` no ignore marker of that file filters a finding.
- No comment filters a finding any more. Some tools run the comments of a Python file as commands. A gate can newly fail. Look at the finding, or use `--honor-inline-ignores` with a marker.
- Reachability, docstring, quotation and prohibition no longer filter a finding. A scanned file writes its own words, and no list of bad forms is complete. More findings can be active, and a gate can newly fail. Secrets were never filtered by them. Heuristics stay.
- A git hook with network or opaque execution in a documentation folder is no longer filtered. A gate can newly fail.
- A Python file whose coding line names an encoding other than the accepted spellings gets `python-source-encoding-hides-code`. The accepted spellings are `utf-8`, `utf8`, `utf-8-sig`, `ascii`, `us-ascii`, `latin-1`, `latin1`, `iso-8859-1`, `utf-8-unix`, `utf-8-dos`, `utf-8-mac`, `iso-latin-1`, `iso-latin-1-unix`, `latin-1-unix` and `iso-8859-1-unix`. PRAETOR compares them in lower case and treats `_` as `-`. Other spellings of the same encodings, for example `latin`, `cp819`, `646` or `utf`, give a false alarm. Two-byte encodings such as gbk are HIGH. A gate can newly fail.
- A `.py` file whose `#!` line does not name Python or PyPy: with `--honor-inline-ignores`, no ignore marker of that file filters a finding. A gate can newly fail.
- `.pyw` files are read as Python. A gate can newly fail.
- A file without read permission: PRAETOR names it as not read, and a scan with `--fail-on` exits 3.
- Settings files and ignore files of the scanned project have no effect on osv-scanner. A manifest that osv-scanner can read and did not read is named, and the scan exits 3. With `--new-since`, an old equal manifest that was not read in the base either does not block. A failed look-up, for example with no network, is an engine error and exits 3. Manifests in `vendor`, `build`, `node_modules` and other folders count too. A gate can newly fail.
- Model files in all folders except `.git`, `.hg` and `.svn` are scanned. With `--new-since`, the walk also enters `.hg` and `.svn`. A folder that cannot be listed gives exit 3. A file with stray NUL bytes is read without them too. A shell script is one such file. A gate can newly fail.
- `secrets` and `aisec` read a file with zero bytes a second time, in full, without those bytes. They do this also when the file looks like UTF-16. A gate can newly fail.
- On Linux a backslash in a file name stays in the report name. A gate can newly fail.
- only-new prints the version and the path of the praetor that it uses. It takes the first `praetor` on PATH. `PRAETOR_EXPECT_VERSION` must match that version. The report says when packages are no longer checked (`meta.compare.packages_no_longer_checked`). A gate can newly fail.
- `meta.scope.not_read_in_full` names files that were not read in full.
- When the Semgrep version probe fails, the home folder in the error line is written as "~".
- PRAETOR lists a dependency file that it knows and osv-scanner does not read as "named, not checked". A tree with only those files is no longer called empty. only-new prints that line one time before its last line.
- For a provider token or a connection string, PRAETOR filters only a whole value that is a known placeholder or has the shape of a reference to a variable, and shows it as FILTERED. The forms are `$NAME`, `%NAME%`, `{NAME}`, `${NAME}`, `$(NAME)`, `%(NAME)s`, `#{NAME}`, `{{NAME}}`, `${{NAME}}` and `<%=NAME%>`. A real password that has one of these shapes is a FILTERED row and does not fail a gate. When such a value stands inside base64 text, the report shows no finding and no row. A gate can newly fail.
- PRAETOR decodes JSON escapes in agent hooks, npm lifecycle scripts, the MCP key and permission flags in JSON files. It judges the `args` of a hook together with its command. A gate can newly fail.

The speed was measured on Linux only.

`README.md` and `references/LIMITS.md` say more.

Walkthroughs: [docs/WALKTHROUGHS.md](../docs/WALKTHROUGHS.md).
