# joomla-version-check

Find which Joomla version a site runs, and whether that version still gets security fixes.

```
$ python joomla_version_check.py https://example.com
Joomla 4.4.13: Joomla 4 has had no security fixes since October 2025. Flaws found since then stay open on this site.
Version read from Joomla's own manifest.
More: https://hardtacksecurity.com/joomla-security/versions/joomla-4
```

It needs Python 3.10 or newer and nothing else: one file, standard library only.

## Use

```
python joomla_version_check.py https://example.com            # plain words
python joomla_version_check.py https://example.com --json     # for scripts
python joomla_version_check.py https://example.com --refresh  # newest version list first
```

| Exit code | Meaning |
| --- | --- |
| 0 | The latest release, or newer than the list knows |
| 1 | A security update is waiting |
| 2 | This Joomla version gets no security fixes |
| 3 | No version found, or the site could not be read |
| 4 | Wrong usage |

Exit codes make it easy to check a list of your own sites from a scheduled job.

**Check only sites you own or have permission to check.**

## How it works

It asks the site for up to four files that Joomla serves to everyone, in this order, and reads the version from the first one that has it:

1. `administrator/manifests/files/joomla.xml`, Joomla's own manifest
2. `language/en-GB/langmetadata.xml`, the English language pack in Joomla 4 and later
3. `language/en-GB/en-GB.xml`, the English language pack in Joomla 3
4. `administrator/language/en-GB/langmetadata.xml`

Then it compares the version with a list of Joomla lines and their security support. The list is built into the script. With `--refresh` it first downloads the newest copy from <https://hardtacksecurity.com/joomla-security/versions.json>, so it knows about releases that came out after your copy of the script. That is the only request it makes to anything other than the site you name.

Many hardened sites block these files, which is good practice. Then the script says so and points you to the version in the administrator area (System, then System Information).

## Where the data comes from

Joomla's release announcements on joomla.org. The pages behind each verdict, with the 2026 Joomla core flaws that affect each version, are at <https://hardtacksecurity.com/joomla-security/versions/joomla-6> (and `joomla-5`, `joomla-4`, `joomla-3`).

## Tests

```
python -m unittest
```

## License

MIT. Made by [Hardtack Security](https://hardtacksecurity.com). Security reports: security@hardtacksecurity.com.
