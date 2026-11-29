"""
Plain-language meaning for every triage signal.

WHY THIS IS A TABLE AND NOT A SECOND MODEL CALL
-----------------------------------------------
The obvious way to write a client-facing report is to ask a model for one.
This does not do that, for three reasons that all point the same way:

  1. The rule engine already knows exactly why it scored what it scored. The
     score is a sum of named signals with fixed weights. Asking a model to
     restate that in friendly language adds a step that can be wrong about
     something the system already knows for certain.

  2. A report is the artefact a client may forward to a lawyer, an insurer or
     a hosting provider. It should say the same thing every time it is
     generated from the same evidence. A model call makes it a coin flip
     whether "ten processes" comes out as "several processes".

  3. Detection already works with the API key revoked. Reporting should too.
     A report that cannot be produced during a provider outage is a report
     that cannot be produced during the incident that matters.

The model's own words still appear — in the engineer report, clearly labelled
as model output, and in the client report only as a short framed paragraph.
What is NOT model output is the part that says what happened and how serious
it is. That stays deterministic, and both audiences see the same facts.

EACH ENTRY
----------
    engineer  the technical meaning, for someone who will act on it
    client    the same fact with no jargon, addressed to the site owner
    matters   why it is evidence rather than trivia
"""
from __future__ import annotations

# ---------------------------------------------------------------------------
# process signals
# ---------------------------------------------------------------------------

SIGNAL_NARRATIVES: dict[str, dict[str, str]] = {
    "exe_deleted": {
        "engineer": "The running binary has been unlinked from disk while the "
                    "process continues to execute. /proc/<pid>/exe resolves to "
                    "a deleted path, so the file exists only in memory.",
        "client": "A program is running on your server that has already erased "
                  "itself from the hard drive, while continuing to run.",
        "matters": "Legitimate software effectively never does this. It is a "
                   "deliberate technique for surviving a file scan and leaving "
                   "nothing for an investigator to find afterwards.",
    },
    "relative_path_exec": {
        "engineer": "Launched by relative path rather than an absolute one, "
                    "which means the working directory decided which binary ran.",
        "client": "The program was started in a way that depends on which "
                  "folder it was launched from, rather than from a fixed "
                  "location on the system.",
        "matters": "Installed software is started from a known absolute path. "
                   "Relative execution is characteristic of something dropped "
                   "into a directory and run where it landed.",
    },
    "exec_from_webroot": {
        "engineer": "Executing from a directory served by the web server and "
                    "writable by the web application.",
        "client": "A program is running from inside your website's own files — "
                  "the folder that holds your pages and images.",
        "matters": "That directory is meant to hold content, not programs. "
                   "Something that can write there has reached your web "
                   "application, which is how the program got onto the server.",
    },
    "exec_from_temp": {
        "engineer": "Executing from a temporary directory (/tmp, /var/tmp or "
                    "/dev/shm).",
        "client": "A program is running from a scratch folder that the system "
                  "clears out periodically.",
        "matters": "Temporary directories are world-writable, which makes them "
                   "the usual landing place for a payload that had to be "
                   "written somewhere fast.",
    },
    "cwd_in_temp": {
        "engineer": "The process is working out of a temporary directory, "
                    "though its binary lives elsewhere.",
        "client": "The program is using a scratch folder as its working "
                  "area.",
        "matters": "Many legitimate services do this — it is where they keep "
                   "runtime files — so on its own it means nothing. Next to "
                   "other evidence it is worth noting, because a temporary "
                   "directory is writable by anyone and is where a second "
                   "stage usually lands.",
    },
    "cwd_in_webroot": {
        "engineer": "The process is working inside web content, though its "
                    "binary is installed somewhere ordinary.",
        "client": "The program is reading and writing inside the website's "
                  "own folder, but the program itself came from a normal "
                  "place on the server.",
        "matters": "On a hosting server this is what a web server does all "
                   "day — PHP workers change into each site's folder because "
                   "that is the site they are serving — so on its own it "
                   "means nothing at all. It is listed because next to other "
                   "evidence it matters: a web shell that spawns a shell "
                   "leaves a process working out of exactly this directory.",
    },
    "generic_process_name": {
        "engineer": "Short, opaque process name that does not match its own "
                    "binary's filename.",
        "client": "The program is using a short, meaningless name that does not "
                  "match the file it actually came from.",
        "matters": "Real software is named after itself. A mismatch is an "
                   "attempt to look unremarkable in a process listing.",
    },
    "high_memory_nonroot": {
        "engineer": "Large resident set held by a non-root account.",
        "client": "A program running under a website account is using a very "
                  "large amount of your server's memory.",
        "matters": "Sustained heavy resource use by a hosting account is the "
                   "signature of mining or cracking work being done on hardware "
                   "someone else is paying for.",
    },
    "mass_parallel_unknown": {
        "engineer": "Many identical copies of a process absent from the "
                    "server's baseline.",
        "client": "The same unfamiliar program is running many times at once.",
        "matters": "Web servers do run many identical workers, which is why "
                   "this only counts when the program is also one this server "
                   "has never run before. Parallel copies of an unknown are how "
                   "a workload is scaled to use everything available.",
    },
    "first_seen": {
        "engineer": "Identity absent from this server's recorded baseline.",
        "client": "This is the first time your server has been seen doing this.",
        "matters": "Weak on its own — every program is new once. It matters as "
                   "context for the other findings alongside it.",
    },
    "unpackaged_daemon_name": {
        "engineer": "A binary carrying the name of a standard system service, "
                    "which no installed package owns. The package manager was "
                    "queried directly and reported no owner.",
        "client": "A program is pretending to be a standard part of your "
                  "server's operating system, but it was not installed by the "
                  "system and is not a genuine part of it.",
        "matters": "On a managed Linux server, system services arrive through "
                   "the package manager and nowhere else. A file wearing a "
                   "system service's name that no package installed did not get "
                   "there legitimately — and impersonating a familiar name is "
                   "specifically chosen to survive someone reading the process "
                   "list.",
    },
    "daemon_name_collision": {
        "engineer": "A genuine package-owned binary of the same name exists "
                    "elsewhere on the filesystem at the same time.",
        "client": "The real version of this system program is also installed, "
                  "in its proper place. The one found here is a second copy "
                  "wearing its name.",
        "matters": "Distributions do not ship two of the same service in two "
                   "locations. The real one being present at the same time is "
                   "what makes this an impersonation rather than an unusual "
                   "installation.",
    },
    "daemon_name_wrong_directory": {
        "engineer": "Carries a system service name but runs from a directory "
                    "no distribution installs system binaries into.",
        "client": "A program named after a core system service is running from "
                  "a folder where such programs never belong.",
        "matters": "The name says system software; the location says otherwise. "
                   "Both cannot be true.",
    },
    "unpackaged_system_binary": {
        "engineer": "No installed package owns this binary.",
        "client": "This program was not installed through your server's normal "
                  "software installer.",
        "matters": "Ordinary on its own — control panels and hand-built "
                   "software are installed this way. It is recorded here "
                   "because it adds weight to the other findings, never as a "
                   "finding by itself.",
    },
    # -----------------------------------------------------------------------
    # scheduled tasks
    # -----------------------------------------------------------------------
    "cron_downloads_or_executes": {
        "engineer": "A scheduled task invokes a downloader or an interpreter "
                    "(curl, wget, base64, nc, python -c, /dev/tcp and similar).",
        "client": "A scheduled job on your server fetches something from the "
                  "internet and runs it, automatically and repeatedly.",
        "matters": "This is the part that makes an infection come back. "
                   "Removing the program without removing this schedule means "
                   "it returns on the next run.",
    },
    "cron_references_writable_path": {
        "engineer": "A scheduled task references a web-writable or temporary "
                    "path.",
        "client": "A scheduled job points at a folder that your website itself "
                  "can write to.",
        "matters": "It links the schedule to the same directory an attacker "
                   "could already write into, which is how a payload gets "
                   "replaced after it is deleted.",
    },
    "cron_new": {
        "engineer": "A scheduled task that was not present at the last "
                    "collection.",
        "client": "A new scheduled job has appeared on your server.",
        "matters": "Scheduled tasks are how something survives a reboot and a "
                   "cleanup. A new one appearing without a change being made is "
                   "worth accounting for.",
    },
    # -----------------------------------------------------------------------
    # files
    # -----------------------------------------------------------------------
    "executable_in_ssh_dir": {
        "engineer": "A program appeared inside an SSH credential directory — "
                    "a location that holds keys and a config file and nothing "
                    "executable.",
        "client": "A program was hidden in the folder that stores the secure "
                  "login keys for one of your accounts.",
        "matters": "That folder is already private, which is exactly why "
                   "something would hide there: its permissions do the "
                   "concealing. Nothing legitimate installs a program into it, "
                   "and a program placed there can run without ever appearing "
                   "in the website or the system's own software list.",
    },
    "executable_dropped_in_webroot": {
        "engineer": "A file with the execute bit, which is not a script the "
                    "web server would interpret, appeared inside web-servable "
                    "content.",
        "client": "A program — not a web page — was placed in the folder your "
                  "website is served from.",
        "matters": "Website software writes pages and scripts. It does not "
                   "write programs. Something that can place an executable in "
                   "web content has already got past the web application.",
    },
    "new_file_in_hidden_dir": {
        "engineer": "A new file appeared inside a hidden directory within web "
                    "content — a path component beginning with a dot.",
        "client": "A new file was added to your website inside a folder that "
                  "is hidden from normal listings.",
        "matters": "Website software has no reason to hide anything in web "
                   "content. Directories named '...' or '.well-known' are "
                   "chosen because they read as ordinary at a glance and sort "
                   "oddly in a file listing.",
    },
    "new_file_in_platform_core": {
        "engineer": "A new file appeared in a platform-owned directory "
                    "(wp-includes, wp-admin, vendor) outside a bulk update.",
        "client": "A new file was added to the part of your website that "
                  "belongs to WordPress itself, rather than to your content.",
        "matters": "Those directories belong to the platform and are rewritten "
                   "wholesale when it updates — which writes hundreds of files "
                   "at once and is recognised as such. A handful arriving there "
                   "was put there by something else.",
    },
    "new_web_executable": {
        "engineer": "A new file the web server will execute appeared in web "
                    "content.",
        "client": "A new program-file was added to your website.",
        "matters": "Sites do gain files legitimately, so on its own this is "
                   "weak. It matters as the thing the stronger findings "
                   "alongside it attach to.",
    },
    "arrived_during_bulk_write": {
        "engineer": "This file appeared alongside many others in the same "
                    "collection, which is the shape of a platform or plugin "
                    "update rather than a deliberate placement.",
        "client": "This file arrived at the same time as many others, which is "
                  "what a software update looks like.",
        "matters": "Recorded so the reasoning is visible. It carries no weight "
                   "and is shown because a reader who sees nothing cannot tell "
                   "that the possibility was considered and dismissed.",
    },
    "critical_file_changed": {
        "engineer": "Contents changed on a monitored file.",
        "client": "One of the important files being watched on your server has "
                  "been modified.",
        "matters": "These files decide who can log in and what your site "
                   "serves. A change nobody made deliberately is a change worth "
                   "explaining.",
    },
    "critical_file_deleted": {
        "engineer": "A monitored file was removed.",
        "client": "One of the important files being watched has been deleted.",
        "matters": "Deletion removes evidence as effectively as it removes "
                   "function, and both are reasons someone would do it.",
    },
    "file_mode_changed": {
        "engineer": "Permission bits changed on a monitored file.",
        "client": "The permissions on a watched file were changed — who is "
                  "allowed to read, write or run it.",
        "matters": "Making a file executable, or readable by everyone, is "
                   "usually a step toward using it rather than the goal.",
    },
    "php_in_webroot_changed": {
        "engineer": "A PHP file inside a web-served directory changed content.",
        "client": "A page on your website was modified.",
        "matters": "A modified page in a live site is how visitors get "
                   "redirected, how card details get captured, and how an "
                   "attacker keeps a way back in after the rest is cleaned up.",
    },
    "watched_file_appeared": {
        "engineer": "A monitored path was observed for the first time.",
        "client": "A file being watched was seen for the first time.",
        "matters": "Usually just the first time we looked at this server. "
                   "Recorded for completeness, scored close to nothing.",
    },
    # -----------------------------------------------------------------------
    # network and authentication
    # -----------------------------------------------------------------------
    "new_listening_port": {
        "engineer": "A listening socket appeared that was not in the baseline.",
        "client": "Your server started accepting connections on a network port "
                  "it was not using before.",
        "matters": "A new open port is a new way in. When it listens on all "
                   "interfaces, it is reachable from outside the machine.",
    },
    "listener_from_writable_path": {
        "engineer": "The process behind a listening socket runs from a "
                    "web-writable or temporary directory.",
        "client": "The program accepting network connections is running from a "
                  "folder your website can write to.",
        "matters": "Something that reached your web application is now "
                   "listening for connections. That is a back door, whatever "
                   "else it also does.",
    },
    "auth_bruteforce": {
        "engineer": "A high volume of failed authentications from one source.",
        "client": "Someone repeatedly tried to guess a login on your server.",
        "matters": "Common background noise on any internet-facing machine. It "
                   "matters as context — particularly next to a successful "
                   "login from the same source.",
    },
    "auth_success": {
        "engineer": "A successful authentication was recorded.",
        "client": "Someone signed in to your server.",
        "matters": "Recorded so a successful login can be matched against the "
                   "failures that preceded it and the activity that followed.",
    },
    # -----------------------------------------------------------------
    # short-lived processes, seen through auditd rather than /proc
    #
    # These need a sentence the others do not: the client will ask their
    # engineer to look, the engineer will run `ps`, and the process will
    # not be there. Every one of these says so, or the report undermines
    # itself.
    # -----------------------------------------------------------------
    "exec_deleted_binary": {
        "engineer": "An execve was recorded for a binary that had already been "
                    "unlinked. The process has since exited, so there is no "
                    "/proc entry left to examine — the kernel's audit record "
                    "is the only trace.",
        "client": "A program ran on your server after deleting itself, and has "
                  "already finished. It will not appear in any list of running "
                  "programs.",
        "matters": "Writing a file, running it and deleting it is the standard "
                   "shape of a dropper. It is designed so that anything looking "
                   "at the disk afterwards finds nothing.",
    },
    "exec_from_temp": {
        "engineer": "A short-lived process executed from a temporary directory "
                    "and has already exited.",
        "client": "Something ran from a scratch folder and finished before it "
                  "could be seen in a list of running programs.",
        "matters": "Temporary directories are world-writable, which makes them "
                   "where a payload lands when it has to be written somewhere "
                   "fast. That it only ran for a moment is not reassuring: most "
                   "of what an intruder does takes a moment.",
    },
    "exec_from_webroot": {
        "engineer": "A short-lived process executed a file inside web-servable "
                    "content.",
        "client": "A program ran from the folder your website is served out of, "
                  "and has already finished.",
        "matters": "Files in that folder can be uploaded by anyone who finds a "
                   "flaw in the site. One of them executing is the step between "
                   "a vulnerable site and a controlled server.",
    },
    "exec_inline_downloader": {
        "engineer": "A shell or interpreter was invoked with code on its command "
                    "line, and that code fetches, decodes or opens a network "
                    "connection. The argv is recorded in full.",
        "client": "A command ran that downloads something from the internet and "
                  "runs it immediately, without saving it anywhere first.",
        "matters": "This is how almost every compromise actually installs "
                   "itself, and it leaves no file behind to find. The command "
                   "line is worth reading closely: it usually names the server "
                   "the payload came from.",
    },
    "exec_fetch_from_volatile": {
        "engineer": "A download tool ran with its working directory in a "
                    "temporary directory or a webroot.",
        "client": "Something downloaded a file into a scratch folder on your "
                  "server.",
        "matters": "Fetching is ordinary. Fetching into a directory that anyone "
                   "can write to, from a process that exits immediately, is the "
                   "first half of install-and-run.",
    },
    "exec_repeated": {
        "engineer": "The same command, byte for byte, executed many times within "
                    "one collection window.",
        "client": "The same command ran over and over in a short period.",
        "matters": "Malware that calls home does it on a timer, so it shows up "
                   "as the same command repeating. Scheduled maintenance looks "
                   "similar, which is why this counts as supporting evidence "
                   "rather than a finding by itself.",
    },
    "exec_unpackaged": {
        "engineer": "The executed binary sits in a system directory but no "
                    "installed package claims ownership of it.",
        "client": "The program lives where the operating system's own programs "
                  "live, but it did not come from the operating system.",
        "matters": "Putting a file where system binaries live is how something "
                   "avoids a second look. Locally compiled software does this "
                   "legitimately, so it only adds weight to other evidence.",
    },
    "exec_first_on_host": {
        "engineer": "This exact command has not been recorded on this host "
                    "before, according to the agent's own history.",
        "client": "This is the first time this server has run this particular "
                  "command.",
        "matters": "On a server that does the same thing every day, something "
                   "genuinely new is worth a look. On its own it means very "
                   "little — new software is also new.",
    },
}


# What an operator should do about a category, in client language. Keyed by
# the leading signal so the report can say something useful without a model.
NEXT_STEPS: dict[str, list[str]] = {
    "exec_deleted_binary": [
        "The process has already exited, so there is nothing to kill and "
        "nothing to find on disk. Do not treat that as the problem being over.",
        "Preserve /var/log/audit/ before it rotates. On a busy server those "
        "records are the only evidence this happened, and they are usually "
        "gone within days.",
        "Look at what ran immediately before and after it. A dropper is a "
        "step in a sequence, and the rest of the sequence is in the same log.",
    ],
    "exec_inline_downloader": [
        "Read the recorded command line: it normally contains the address the "
        "payload was fetched from, which is the most useful single fact here.",
        "Block that address at the firewall, then find what reached it — the "
        "parent process in this record is where to start.",
        "Check whether it succeeded. A download that failed and a download "
        "that ran are very different mornings.",
    ],
    "exe_deleted": [
        "Do not restart the server yet. The program exists only in memory, and "
        "a reboot destroys the only copy anyone could examine.",
        "Have the running binary recovered from memory before anything is "
        "stopped or removed.",
        "Assume the account this ran under is compromised, and that any "
        "password reused elsewhere is compromised with it.",
    ],
    "unpackaged_daemon_name": [
        "Do not remove the file yet. Keep it for examination — it is the "
        "clearest evidence of how the server was accessed.",
        "Treat every account on this server as compromised until shown "
        "otherwise. Something had enough access to place a file in a system "
        "directory.",
        "Review how administrative access to this server is granted, including "
        "SSH keys and any shared credentials.",
    ],
    "cron_downloads_or_executes": [
        "Remove the scheduled job before removing anything it installs. In the "
        "other order the infection simply returns.",
        "Check the scheduled jobs of every account on the server, not only the "
        "one where this was found.",
    ],
    "exec_from_webroot": [
        "Update the website application, its themes and its plugins. Something "
        "reachable from the web was able to write a program into your site's "
        "folder.",
        "Change the hosting account password and any database password stored "
        "in the site's configuration.",
    ],
    "php_in_webroot_changed": [
        "Compare the modified pages against a known-good copy or a backup taken "
        "before the change.",
        "Check for further modified files across the whole account, not just "
        "the ones listed here.",
    ],
    "new_listening_port": [
        "Confirm whether this service is meant to be running and meant to be "
        "reachable from outside the machine.",
        "If it is not, block it at the firewall before removing it, so the "
        "process can still be examined.",
    ],
}

GENERIC_NEXT_STEPS = [
    "Have someone technical review the detailed findings in the engineer "
    "report attached to this incident.",
    "Preserve the server's current state until that review is done — do not "
    "reinstall or reboot.",
]
