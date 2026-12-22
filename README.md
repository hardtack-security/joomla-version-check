# joomla-version-check

Find which Joomla and PHP versions a site runs, whether each still gets security fixes, and how long you have before that stops.

```
$ python joomla_version_check.py https://example.com --php 8.2
Joomla 4.4.13: Joomla 4 has had no security fixes since October 2025. Flaws found since then stay open on this site.
  Read from Joomla's own manifest.
  More: https://hardtacksecurity.com/joomla-security/versions/joomla-4
PHP 8.2: PHP 8.2 gets security fixes until 31 December 2026: 9 days left. Move to PHP 8.3 (fixes until 31 December 2027), PHP 8.4 (fixes until 31 December 2028), PHP 8.5 (fixes until 31 December 2029) or PHP 8.6 (fixes until 31 December 2030). Pick one that your Joomla version and extensions support.
```

(An example, run on 22 December 2026.) It needs Python 3.10 or newer and nothing else: one file, standard library only.

## Use

```
python joomla_version_check.py https://example.com             # Joomla, and PHP if the server shows it
python joomla_version_check.py https://example.com --php 8.2   # you know the PHP version
python joomla_version_check.py --php 8.2.37                    # PHP only
python joomla_version_check.py https://example.com --json      # for scripts
python joomla_version_check.py https://example.com --refresh   # newest support dates first
python joomla_version_check.py https://example.com --warn-days 365
```

| Exit code | Meaning |
| --- | --- |
| 0 | Nothing to do |
| 1 | An update is waiting, or support ends within 180 days (change it with `--warn-days`) |
| 2 | Joomla or PHP gets no more security fixes |
| 3 | No version found, or the site could not be read |
| 4 | Wrong usage |

The exit code is the worse of the Joomla and PHP results, counting only the ones it could find. That makes it easy to check a list of your own sites from a scheduled job.

**Check only sites you own or have permission to check.**

## How it works

It asks the site for up to four files that Joomla serves to everyone, in this order, and reads the version from the first one that has it:

1. `administrator/manifests/files/joomla.xml`, Joomla's own manifest
2. `language/en-GB/langmetadata.xml`, the English language pack in Joomla 4 and later
3. `language/en-GB/en-GB.xml`, the English language pack in Joomla 3
4. `administrator/language/en-GB/langmetadata.xml`

For PHP, it reads the `X-Powered-By` and `Server` headers of the site's home page. Most servers hide PHP there, which is good practice. Then find the version in Joomla's administrator area (System, then System Information) and give it with `--php`.

It compares both with lists of support dates that are built into the script. With `--refresh` it first downloads the newest ones: Joomla from <https://hardtacksecurity.com/joomla-security/versions.json> and PHP from <https://www.php.net/releases/branches.php>. Those are the only requests it makes to anything other than the site you name.

**PHP from a Linux system or host:** some of them add security fixes to an older PHP themselves, without changing its version number. The script cannot see that. If yours does, ask until when.

Many hardened sites block the Joomla files, which is good practice. Then the script says so and points you to the version in the administrator area (System, then System Information).

## Where the data comes from

Joomla's release announcements on joomla.org, and PHP's [supported versions](https://www.php.net/supported-versions.php) page. The pages behind each verdict, with the 2026 Joomla core flaws that affect each version, are at <https://hardtacksecurity.com/joomla-security/versions/joomla-6> (and `joomla-5`, `joomla-4`, `joomla-3`).

## Tests

```
python -m unittest
```

## License

MIT. Made by [Hardtack Security](https://hardtacksecurity.com). Security reports: security@hardtacksecurity.com.
