# Mail Triage

Mail Triage is an offline Python tool for inspecting saved email. Open the local dashboard or run the CLI to see which rules triggered, the evidence for each rule, and what an analyst could check next.

![Mail Triage dashboard showing three indicators in a fictional suspicious email](assets/dashboard.png)

## Run locally

Requires Python 3.10 or newer and a modern browser. Python dependencies, accounts, and internet access are unnecessary.

```sh
python3 -m triage dashboard
```

Open [http://127.0.0.1:8765](http://127.0.0.1:8765). The suspicious demo opens first. Select a different demo or drop a saved `.eml` onto the upload area. Use **Headers** to inspect the parsed identities, **URLs & files** to see actual URL hosts and attachment metadata, and **Methodology** to see the scoring rules and coverage. **Export JSON** downloads the current report.

The same analysis is available from the command line.

```sh
python3 -m triage analyze samples/benign.eml
python3 -m triage analyze samples/suspicious.eml > suspicious-report.json
python3 -m unittest discover -s tests -v
```

## Deploy the demo on Vercel

Import this repository in Vercel with the repository root as the project directory. The included `vercel.json` builds the dashboard to `dist/` with `python3 -m triage.build_demo`. Python generates the three fictional reports at build time. The hosted dashboard supports sample switching, evidence inspection, and JSON export. For private email uploads, use the local dashboard or CLI above.

## Interview demo

| Saved email | Score | What to show |
| --- | ---: | --- |
| [Benign message](samples/benign.eml) | 0 · Low | From and Reply-To both use `studio.example`. The only URL uses the hostname `docs.studio.example` and has no user info. |
| [Suspicious message](samples/suspicious.eml) | 80 · High | Reply-To switches from `northstar.example` to `casework.example` (+30). One URL uses the IP host `192.0.2.41` (+25). Another displays `northstar.example` as user info while the host is `casework.example` (+25). |
| [Unusual URL](samples/unusual-url.eml) | 25 · Medium | User info triggers one rule. The report lists `reference.txt` from its MIME header. |

Start with the benign email, switch to the suspicious one, and open **Findings**. Point to the actual destination after the `@` in the second URL. Then show how the report recommends preserving and escalating the original for analyst review. The samples use [reserved example domains](https://www.iana.org/domains/root/db/example.html) and [documentation IP space](https://www.iana.org/assignments/iana-ipv4-special-registry).

## Rules and data flow

| Indicator | Points | Evidence used |
| --- | ---: | --- |
| Reply-To domain mismatch | +30 | Compare the From and Reply-To domains when both headers contain one unambiguous mailbox. The comparison uses the full domain and ignores case. |
| Literal IP host | +25 | Parse the URL authority with `urllib.parse.urlsplit` and test the host with `ipaddress`. Standard IPv4 and IPv6 literals are supported. |
| URL user info | +25 | Check for a user-info component in the URL authority. An `@` in the path or query does not trigger the rule. |

Each rule contributes points once per message, even when several unique URLs trigger it. **Low** is 0–24, **Medium** is 25–49, and **High** is 50–80 under the current rules. These are illustrative triage thresholds, and the score has no statistical calibration.

The shared analyzer parses message bytes with Python’s `email` library. It decodes plain-text MIME bodies, extracts HTTP(S) URL candidates as text, records malformed fields, and returns a versioned JSON report. Attachment filenames and content types come from MIME metadata. Attachment payloads and attached email bodies are excluded from URL inspection. Email uploads are processed in memory on loopback. The app makes no requests to extracted URLs or external services.

## Where the rules can fail

- **False positives** can arise from customer support using a separate reply domain, an internal service linking to an IP, or an old application using URL user info.
- **False negatives** include malicious messages with a matching Reply-To, ordinary HTTPS URLs, HTML-only links, shortened links, obfuscation, compromised senders, or malicious attachments. A low score leaves these possibilities open.
- **Parsing coverage** appears in the report for missing fields, malformed headers, MIME defects, and malformed URL candidates. URL extraction uses a text pattern and is approximate. The tool accepts files up to 5 MiB, inspects up to 250 unique URL candidates, and skips candidates longer than 4,096 characters. Reports indicate when a URL inspection limit is reached.
- **Report handling** matters because exported JSON includes email addresses and literal URLs, which can contain sensitive tokens. Use the supplied samples for public demos.

### Email authentication

**SPF** authorizes sending servers for an SMTP identity. **DKIM** verifies a domain’s cryptographic signature over selected headers and the body. **DMARC** checks whether a passing SPF or DKIM identity aligns with the domain in the visible From header. Arbitrary saved headers can contain untrusted authentication claims. Mail Triage leaves authentication unverified, so use trusted gateway results when authentication evidence is needed. [SPF, RFC 7208](https://www.rfc-editor.org/info/rfc7208), [DKIM, RFC 6376](https://www.rfc-editor.org/info/rfc6376), [DMARC, RFC 9989](https://www.rfc-editor.org/info/rfc9989).
