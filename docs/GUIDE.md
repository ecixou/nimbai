# Nimbai in pictures

From download to the first report in about ten minutes. You need an AWS
account or a Google Cloud project you can sign in to in the browser, and
nothing else. All pictures use Nimbai's built-in example data.

## 1. Download and start

Take the file for your system from
[Releases](https://github.com/ecixou/nimbai/releases/latest):

| System | File | Then |
|---|---|---|
| Windows | `nimbai-…-windows-amd64.zip` (`arm64` for ARM laptops) | Unpack it to a folder you keep, such as `Documents\Nimbai`, and double-click `nimbai.exe`. |
| macOS | `nimbai-…-darwin-arm64.tar.gz` (Apple silicon) or `darwin-amd64` (Intel) | Double-click to unpack. Right-click `nimbai`, *Open*, and confirm once. |
| Linux | `nimbai-…-linux-amd64.tar.gz` | `tar xzf nimbai-*.tar.gz` and run `./nimbai`. |

The downloads are not signed yet, so the system asks once. Windows: *More
info*, *Run anyway*. macOS: right-click, *Open*, or System Settings, Privacy &
Security, *Open Anyway*.

Nimbai opens in your browser. The first start also puts a **Nimbai icon** in
your Start menu or Applications and on your desktop: next time, start it from
there. The small window that comes with it is Nimbai itself; closing it stops
Nimbai. (`nimbai shortcut --remove` takes the icons away.)

## 2. Quick start: give Nimbai read-only access

A new Nimbai opens on **Setup, Quick start**.

![Quick start](img/guide/01-quick-start.png)

**AWS**

1. Click **Open AWS CloudShell** and sign in to the account you want checked.
   CloudShell is a terminal in your browser, part of every AWS account, free.
2. Click **Copy the AWS block**, paste it into CloudShell and press Enter.
   Leave *look inside servers* ticked if you want disk and memory of your
   servers checked too.
3. After a minute it prints `done` and one line that starts with `nimbai:aws:`.
   Copy that whole line.

**Google Cloud**

1. Click **Open Cloud Shell**. Type the project ID into Nimbai first if Cloud
   Shell is not already set to that project.
2. Click **Copy the Google Cloud block**, paste it into Cloud Shell, press Enter
   and allow Cloud Shell to use your login if it asks.
3. It prints one line that starts with `nimbai:gcp:`. Copy that whole line.

**Then**, in Nimbai: paste the line into **Paste the line here** and press
**Connect**. Nimbai stores it encrypted, waits until the new access works
(up to half a minute) and offers **Scan it now**.

![The block and the line](img/guide/02-quick-start-block.png)

What the block makes, in plain words:

* **AWS**: a role that may only call Describe, List and Get, and a user
  `nimbai-runner` that may do nothing but use that role. Its key is in the line
  you pasted.
* **Google Cloud**: a service account `nimbai-reader` with viewer roles only,
  and a key for it, in the line you pasted.

Running the block again makes a new key and retires the old one, so a lost
line is no loss. The block ends with the command that **removes everything it
made**: paste that into the same terminal when you are done with Nimbai.

> Already use the AWS CLI on this computer? Its profiles are listed under
> **Setup, AWS** by themselves. Use gcloud? Add the project under **Setup,
> Google Cloud** with your own login; then no key is made at all.

## 3. Scan

Choose the account or project under **Scan** and press **Start scan**. A
first scan takes one to five minutes; the log shows what is being read.

![Scan](img/guide/03-scan.png)

## 4. Read the map

When the scan is done the map opens. On the left: everything Nimbai found,
most serious first, grouped by kind (security, cost, reliability, infrastructure
as code, operations). On the right: your resources, grouped by network.
Bigger circles cost more; red ones look unused.

![The map](img/guide/04-map.png)

Click a finding to see what it means, what to do and what it touches.

![A finding](img/guide/06-finding.png)

**Costs** at the top shows where the money goes.

![Costs](img/guide/05-costs.png)

## 5. Watch for problems

**Problems** shows only what is wrong right now: unhealthy targets, stopped
services, full disks, alarms. Nothing healthy is drawn, so an empty screen
means all is quiet. After a scan, press **Watch this account for problems**,
or start it here with **+**. It can open in its own window for a second
screen, and it can post to Slack, Mattermost or Discord (**Setup,
Notifications**).

![Problem Monitor](img/guide/07-problems.png)

## 6. Make a report

**Report** lists every scan. **Generate report** makes a document for the
owner of the account: what was found, what it costs, what to do first. Tick
*anonymise* to remove names and account numbers before you share it.

![Report](img/guide/08-report.png)

![The report](img/guide/13-audit.png)

## 7. Ask the AI (optional)

**AI analysis** has a language model explain a scan, or answer a question
about it. Choose the model under **Setup, AI model**: a cloud model with your
own API key, or a local one (Ollama) that never leaves your computer. Before
anything is sent, Nimbai shows exactly what would go, with names and account
numbers removed, and asks.

![AI analysis](img/guide/09-ai.png)

## 8. Exceptions

Some findings are fine on purpose: a server kept idle for a migration, a
bucket that is public by design. Add the reason under **Setup, Exceptions**,
with an end date if you like. From then on the finding is shown with your
reason and left out of the counts and the money.

![Exceptions](img/guide/10-exceptions.png)

## 9. Done with it?

* Remove the access: paste the removal command the Quick start block printed
  into the same cloud terminal.
* Remove the connection in Nimbai: **Setup, AWS** or **Setup, Google Cloud**.
* Remove Nimbai: `nimbai shortcut --remove`, then delete the program and the
  folder `.nimbai` in your home folder (it holds the scans and the encrypted keys).
