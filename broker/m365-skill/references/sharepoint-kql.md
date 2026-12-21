# SharePoint and OneDrive search (KQL)

`m365_files_search` runs Microsoft Search over SharePoint and OneDrive files the account can open.
The `query` is KQL (Keyword Query Language), passed as it is.

## Words and phrases

- `budget forecast`: files with both words (in the name, the text or the properties).
- `"capital plan"`: the exact phrase.
- `budget*`: words starting with budget.
- `budget OR forecast`, `budget NOT draft`: AND, OR and NOT in capitals; parentheses group.

## Properties

| Property | Example | Matches |
|---|---|---|
| `filename:` | `filename:"site plan"` | the file name |
| `filetype:` | `filetype:xlsx` | the extension |
| `title:` | `title:procedure` | the document title |
| `author:` | `author:"Sam Lee"` | who wrote it |
| `path:` | `path:"https://contoso.sharepoint.com/sites/Ops"` | files under that address |
| `LastModifiedTime>=` | `LastModifiedTime>=2026-11-01` | changed on or after |
| `Created<` | `Created<2026-01-01` | created before |

Examples:

- `filetype:docx procedure path:"https://contoso.sharepoint.com/sites/Ops"`
- `filetype:xlsx forecast LastModifiedTime>=2026-10-01`
- `"site plan" NOT draft`

## What comes back

Each hit has `site_id` and the file's `name` and `web_url`. To read a hit's contents, list its
folder with `m365_files_list` (the site id and a path), then `m365_files_read` or `m365_files_get`.

- At most `top` hits (default 10, at most 100).
- With `Sites.Selected`, search covers at most the sites granted to the app.

Microsoft's reference: "Keyword Query Language (KQL) syntax reference" in the SharePoint
documentation.
