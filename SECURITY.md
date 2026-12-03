# Security Policy

## Supported versions

Only the latest [release](https://github.com/enareto/pqc-checker/releases)
and the `main` branch are supported. This is a preview; please update before
reporting.

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Report them
privately through GitHub: on this repository's **Security** tab, click
**Report a vulnerability**.

Include the extension version, browser and OS, steps to reproduce, and what
you think the impact is.

This is a small, volunteer-maintained project for experimentation. 

## What counts

Because the extension uses Chrome's `debugger` permission, we especially
want to hear about:

- Anything that lets a web page read, influence or abuse the extension's
  debugger access (e.g. running code in other tabs, reading other tabs'
  data).
- Any data leaving the device, or more being read than the README describes.
- A site being shown as post-quantum (green **PQ**) when the connection
  wasn't, or a way for a site to cause that. A false "safe" result is
  treated as a security bug.

A site wrongly shown as *not* post-quantum is an ordinary bug: please open a
normal issue for that.

Out of scope: weaknesses in Chrome itself, in the sites you visit, or in the
local test servers under `tests/`.
