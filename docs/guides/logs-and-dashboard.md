# Logs and Dashboard

For anyone who wants to look back at runs, hand them out or delete them.

> [!IMPORTANT]
> Prompts and replies are kept in full, masked and blocked text too. Do not type real personal data.

## Find a run

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/logs-dark.png">
  <img src="../images/screens/logs-light.png" width="800" alt="The Logs page with its filters and a table of runs.">
</picture>

1. Open **Logs**.
2. Type a word under **Search**, or press a result such as **Blocked**. **Clear filters** shows everything again.
3. Click the first icon in a row for the quick view, or the row for the whole run.

Choose **All but Benchmark** under **Source** to leave out the runs of the vendor comparison. The choice is there when such runs exist.

## Hand out a run

Open the run and press **Print or save as PDF**. Send the PDF: the link only works for people who can sign in. They see the run right after the
sign-in.

On the Playground, **Open or print this run** at the top of a result opens the same page in a new tab.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/run-page-dark.png">
  <img src="../images/screens/run-page-light.png" width="800" alt="The page of one run, made for printing.">
</picture>

For a spreadsheet, press **Export** on the Logs page. CSV and JSON contain the runs that match your filters.

## Delete runs

1. Set the filters to what should go. Without a filter, it is everything.
2. Press **Delete all**. With filters, the button says how many.
3. Read the question, then confirm. This cannot be undone.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/logs-delete-dark.png">
  <img src="../images/screens/logs-delete-light.png" width="800" alt="The question before deleting: 14 of 48 runs match, the others stay.">
</picture>

A backup of the server still has the deleted runs. See [DEPLOYMENT.md](../DEPLOYMENT.md).

## The Dashboard

It counts the runs of the Playground and of Gateway Mode. Runs of the Benchmark page are not counted.

1. Before a meeting, press **Start a demo**. The page counts from now. Nothing is deleted, and this browser remembers it for 24 hours.
2. During the demo, the page shows how the runs ended, what was found and how long each step took.
3. Afterwards, press **Export report**. The print window opens, and you can save a PDF there.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/dashboard-start-dark.png">
  <img src="../images/screens/dashboard-start-light.png" width="800" alt="The Dashboard right after Start a demo: ready, and counting from now.">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../images/screens/dashboard-dark.png">
  <img src="../images/screens/dashboard-light.png" width="800" alt="The Dashboard during a demo: the number of blocked runs, how all runs ended, and what was found.">
</picture>

Use **1 hour**, **24 hours**, **7 days** or **30 days** to look further back. **Show as a table** gives the numbers behind a chart.

## If something is wrong

| What you see | What to do |
|---|---|
| A run is missing | Press **Clear filters**. |
| The Dashboard shows old runs | Press **Start a demo**, or choose a shorter time. |
| Many runs are **Scan failed** | [A scan failed](../TROUBLESHOOTING.md#a-scan-failed) |
| Many runs are **Model error** | [The model did not answer](../TROUBLESHOOTING.md#the-model-did-not-answer) |
