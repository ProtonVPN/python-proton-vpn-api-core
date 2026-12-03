"""
Registry for modular components of the VPN API.

Any type can be registered as long as it implements the `Entry` protocol, the
type can then be retrived by its key or by iterating over the available
implementations.

This is a simpler and more dynamic alternative to using entry points.

Copyright (c) 2023 Proton AG

This file is part of Proton VPN.

Proton VPN is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

Proton VPN is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with ProtonVPN.  If not, see <https://www.gnu.org/licenses/>.
"""
import importlib

from abc import abstractmethod
from typing import Iterator, Optional, Protocol


class Entry(Protocol):  # pylint: disable=R0903
    """
    Registry entries must implement this protocol.
    """
    @classmethod
    @abstractmethod
    def get_key(cls) -> str:
        """
        Type name the implementation will be registered under.

        To be implemented by subclasses.

        :return: The type name the implementation will be registered under.
        """
        raise NotImplementedError

    @classmethod
    @abstractmethod
    def get_priority(cls) -> int:
        """
        Priority of the implementation.

        To be implemented by subclasses.

        :return: The priority of the implementation.
            Lower values indicate higher priority.
        """
        raise NotImplementedError

    @classmethod
    @abstractmethod
    def validate(cls) -> bool:
        """
        Determines whether the implementation is valid or not.
        To be implemented by subclasses.

        If this method returns `False` then the implementation
        will be skipped.

        :return: `True` if the implementation is valid or `False` otherwise.
        """
        raise NotImplementedError


class Registry:
    """
    Registry of implementations.

    This class is used to keep track of the available implementations.
    """

    def __init__(self):
        self._registry = {}

    def register(self, entry_type: type[Entry]):
        """
        Registers an implementation.

        Kill switch and connection protocol back-ends share one registry, so
        a key already taken by a different implementation is refused rather
        than silently replaced.
        """
        key = entry_type.get_key()
        registered = self._registry.get(key)
        if registered is not None and registered is not entry_type:
            raise ValueError(
                f"Can't register {entry_type.__name__} under {key!r}: "
                f"already taken by {registered.__name__}"
            )

        self._registry[key] = entry_type

    def register_from_registrars(self, registrars):
        """Registers implementations by calling each registrar with this registry."""
        for registrar in registrars:
            registrar(self)

    def register_from_module(self, module: str):
        """
        Registers implementations under the given root module.
        """
        self.register_from_registrars(
            # pylint: disable-next=line-too-long
            [importlib.import_module(module).register]  # noqa: E501 # nosemgrep: python.lang.security.audit.non-literal-import.non-literal-import
        )

    def get(self, key: str) -> Optional[type[Entry]]:
        """
        Returns the implementation for the given key.

        :raises RuntimeError: if there's no valid implementation for the given key.
        """
        if entry := self._registry.get(key, None):
            if entry.validate():
                return entry

        raise RuntimeError(f"No valid implementation found for {key}")

    def iter(self, interface: type) -> Iterator[type[Entry]]:
        """
        Returns an iterator over the available entries ordered by
        priority and filtered by validity.

        Entries are validated lazily, in priority order, as the iterator is
        consumed: taking only the first one skips validating the rest.
        """
        return filter(lambda cls: cls.validate(), self.iter_all(interface))

    def iter_all(self, interface: type) -> Iterator[type[Entry]]:
        """
        Returns an iterator over the entries implementing the given interface,
        ordered by priority, without validating them.

        Entries without a priority are left out.
        """
        def has_priority(cls):
            return issubclass(cls, interface) and cls.get_priority() is not None

        return iter(
            sorted(
                filter(has_priority, self._registry.values()),
                key=lambda cls: cls.get_priority()
            )
        )

    def has_any_valid(self, interface: type) -> bool:
        """
        Checks if there is at least one valid entry in registry for given interface.
        """
        for entry_class in self._registry.values():
            if issubclass(entry_class, interface) and entry_class.validate():
                return True

        return False
