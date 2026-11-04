#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Data model (secrets, dirs, and files)
"""

import os
import datetime
import sortedcontainers

class Attachment:
    """A file attached to an Identity (e.g. an SSH/PGP private key), addressed via a stable,
    randomly-generated logical item id - resolved through the Luggage's central index, never
    a raw node/block coordinate. format_version 2 only (see ROADMAP.md's structural privacy
    redesign, C.4): relocating the underlying node during a decoy-shuffle only ever needs the
    index updated, never this object. Nameless at the storage layer - name/type are carried
    here, not by the block itself, so the block's own content never reveals what it is.

    Legacy: secrets are plain strings now and attachments no longer exist; this class is kept
    only so a Luggage written in the structured shape can still be read and converted
    (`secret flatten`). Content is never embedded here, only the pointer (name/type/item_id).

    Reserved `type` values (convention only, 2026-10-13 - never validated/enforced, any string
    works): "ssh_private_key"/"ssh_public_key"/"ssh_certificate" (an OpenSSH cert),
    "gpg_private_key"/"gpg_public_key". Key material belongs here, as an attachment, rather
    than as an Identity field (see Identity's own docstring) specifically because it's binary
    and can be arbitrarily large.
    """

    def __init__(self, name: str, type: str, item_id: str):
        self.name = name
        self.type = type
        self.item_id = item_id

    def to_jsonable(self) -> dict:
        return {"name": self.name, "type": self.type, "item_id": self.item_id}

    @classmethod
    def from_jsonable(cls, obj: dict) -> "Attachment":
        return cls(name=obj["name"], type=obj["type"], item_id=obj["item_id"])

    def __repr__(self):
        return f"Attachment(name={self.name!r}, type={self.type!r}, item_id={self.item_id!r})"

    def __eq__(self, other):
        return isinstance(other, Attachment) and self.to_jsonable() == other.to_jsonable()


class Identity:
    """One account/identity within a Secret - several accounts for the same site/type are
    independent Identities, each with its own open-ended typed key:value pairs (username,
    password, an OTP seed, recovery tokens, ...) and zero-or-more attached files. format_version
    2 only.

    Reserved `fields` keys (convention only, 2026-10-13 - `fields` stays a fully open-ended
    dict, nothing here is validated or enforced, any key/value works):
    - "user": the login username. Before `Identity.name` existed this doubled as the
      identity's own name/label; it still does for an identity without a `name` (see `label`).
    The identity's own name/label within the secret - the selector a caller uses to pick one
    identity out of several e.g. distinguishing a
    personal and a work account on the same site - is the optional `name` attribute (not a
    field). It may differ from, or equal, the "user" field.
    - "pass": the identity's main secret value (password, API key, token - whatever "the one
      thing you type to log in" means for this site/type).
    - "otp": a TOTP/HOTP seed (base32) - generation itself is unchanged stdlib
      (hmac/hashlib/base64.b32decode), only where the seed is stored is new.
    For SSH/GPG key material, see Attachment's own docstring instead - it belongs there
    (binary, arbitrary size), not as a field here.
    """

    def __init__(self, fields: dict = None, attachments: list = None, name: str = None):
        self.fields = dict(fields) if fields is not None else {}
        self.attachments = list(attachments) if attachments is not None else []
        self.name = name

    @property
    def label(self) -> str:
        """What this identity is called to the user: its own `name` if it has one (2026-10-23),
        else its "user" field (how every identity was named before `name` existed), else ""."""
        return self.name or self.fields.get("user") or ""

    def to_jsonable(self) -> dict:
        # "name" is only written when set, so an identity without one serializes byte-for-byte
        # as before (and older code reading a newer file just never sees the key).
        obj = {"fields": dict(self.fields),
               "attachments": [a.to_jsonable() for a in self.attachments]}
        if self.name:
            obj["name"] = self.name
        return obj

    @classmethod
    def from_jsonable(cls, obj: dict) -> "Identity":
        return cls(fields=obj.get("fields", {}),
                   attachments=[Attachment.from_jsonable(a) for a in obj.get("attachments", [])],
                   name=obj.get("name"))

    def __repr__(self):
        # Field VALUES are redacted (field names and attachment names are not secret by
        # themselves) so an uncaught exception, log line, or debugger printing an Identity
        # does not leak plaintext credentials into stderr/logs/history.
        return (f"Identity(name={self.name!r}, fields={{{', '.join(repr(k) for k in self.fields)}}} "
                f"<values redacted>, attachments={[a.name for a in self.attachments]})")

    def __eq__(self, other):
        return isinstance(other, Identity) and self.to_jsonable() == other.to_jsonable()


class Secret:
    """Secret stored in the Luggage (format_version 2 only - see ROADMAP.md's structural
    privacy redesign, Change D). Groups by type/site (e.g. a website, an email account, an SSH
    key) - zero or more independent Identities (several accounts for the same site), each
    holding its own fields/attachments.

    Not the same shape as format_version 1's secrets: those store a plain Python string per
    name (luggage.secrets[name] = "some string"), unrelated to this class.
    """

    def __init__(self, type_or_site: str = "", identities: list = None):
        self.type_or_site = type_or_site
        self.identities = list(identities) if identities is not None else []

    def to_jsonable(self) -> dict:
        return {"type_or_site": self.type_or_site,
                "identities": [i.to_jsonable() for i in self.identities]}

    @classmethod
    def from_jsonable(cls, obj: dict) -> "Secret":
        return cls(type_or_site=obj.get("type_or_site", ""),
                   identities=[Identity.from_jsonable(i) for i in obj.get("identities", [])])

    def __repr__(self):
        # Delegates to Identity.__repr__, which redacts field VALUES (field/attachment names
        # are not secret by themselves) - so an uncaught exception, log line, or debugger
        # printing a Secret never leaks plaintext credentials into stderr/logs/history.
        return (f"Secret(type_or_site={self.type_or_site!r}, "
                f"identities=[{', '.join(repr(i) for i in self.identities)}])")

    def __eq__(self, other):
        return isinstance(other, Secret) and self.to_jsonable() == other.to_jsonable()


def tidy_text(text: str) -> str:
    """Text with no indentation or trailing spaces on any line, runs of blank lines reduced to
    one blank line, and no blank lines at the start or end."""
    lines = [line.strip() for line in str(text).splitlines()]
    tidy = []
    for line in lines:
        if line or (tidy and tidy[-1]):
            tidy.append(line)
    while tidy and not tidy[-1]:
        tidy.pop()
    return "\n".join(tidy)


def secret_to_text(secret) -> str:
    """The plain-text form of a (legacy, structured) Secret: one `key: value` line per field,
    one block per identity (blocks separated by a blank line). An identity's name is written on
    a line above its pairs only when it differs from its own `user` value. A secret that is
    just one `value` field (the flat shape) is that text, verbatim. type_or_site is not kept
    (it was the secret's own name). Raises ValueError if any identity has attachments: their
    content cannot be a string and is never dropped silently."""
    if any(identity.attachments for identity in secret.identities):
        raise ValueError("has attachments")
    if len(secret.identities) == 1 and list(secret.identities[0].fields) == ["value"] \
            and not secret.identities[0].name:
        return tidy_text(secret.identities[0].fields["value"])
    blocks = []
    for identity in secret.identities:
        lines = []
        if identity.name and identity.name != identity.fields.get("user"):
            lines.append(identity.name)
        for key, value in identity.fields.items():
            first, *rest = str(value).splitlines() or [""]
            lines.append(f"{key}: {first}")
            lines.extend(rest)
        blocks.append("\n".join(lines))
    return tidy_text("\n\n".join(blocks))


class Node:
    """Node in the encrypted file system
    """

    def __init__(self, name, parent):
        self.name = name
        self.parent = parent

    def get_all_descendents(self):
        """Return a generator that returns this node, all files and directories contained under it.
        """
        pending_nodes = [self]
        seen_nodes = set()
        while pending_nodes:
            node = pending_nodes.pop()
            yield node
            try:
                for child in node.children.values():
                    if child in seen_nodes:
                        raise RuntimeError("Circular refernce")
                    pending_nodes.append(child)
                    seen_nodes.add(child)
            except AttributeError:
                pass

    def get_descendents(self, get_files, get_dirs):
        """Generator of the list of self and (if applicable) all descendent
        files and dirs, filtered by type.
        :param get_files: if True, model.File descendents will be generated
        :param get_dirs: if True, model.Dir descendents will be generated
        """

        pending_nodes = [self]
        seen_nodes = set()
        while pending_nodes:
            node = pending_nodes.pop()
            try:
                for child in node.children.values():
                    if child in seen_nodes:
                        raise RuntimeError("Circular refernce")
                    pending_nodes.append(child)
                    seen_nodes.add(child)
                if get_dirs:
                    yield node
            except AttributeError:
                if get_files:
                    yield node

    @property
    def path(self):
        if self.parent is None:
            return str(os.sep)

        elements = [self.name]
        s = self
        while s.parent is not None:
            elements.append(s.parent.name if s.parent.parent is not None else '')
            s = s.parent
        return os.sep.join(reversed(elements))


class Dir(Node):
    """Directory (folder) node
    """

    def __init__(self, name, parent=None, children=None):
        super().__init__(name=name, parent=parent)
        self.children = sortedcontainers.SortedDict() if children is None \
            else sortedcontainers.SortedDict({c.name: c for c in children})

    def __iter__(self):
        """Iterate over children of this dir
        """
        return iter(self.children.values())

    def __repr__(self):
        return f"Dir(name={repr(self.name)}, " \
               f"parent={repr(self.parent.name) if self.parent is not None else None}, " \
               f"children={repr(','.join(c.name for c in self.children.values()))})"


class File(Node):
    """Encrypted file
    """

    def __init__(self, name, parent=None, token_id=None):
        super().__init__(name=name, parent=parent)
        self.token_id = token_id

    def __repr__(self):
        return f"File(name={repr(self.name)}, parent={repr(self.parent.name)}, token_id={self.token_id})"
