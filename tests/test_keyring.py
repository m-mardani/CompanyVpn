"""Credential-store migration checks; never read the developer's keyring."""
import sys,unittest,types
from pathlib import Path
from unittest import mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from core import SystemKeyringVault
class KeyringTests(unittest.TestCase):
    def test_linux_clear_removes_both_new_store_and_legacy_secret(self):
        item=mock.Mock();item.is_locked.return_value=False
        collection=mock.Mock();collection.is_locked.return_value=False;collection.search_items.return_value=[item]
        storage=mock.Mock();storage.get_default_collection.return_value=collection
        vault=object.__new__(SystemKeyringVault);vault.keyring=mock.Mock()
        with mock.patch('core.sys.platform','linux'),mock.patch.dict(sys.modules,{'secretstorage':storage}):vault.clear()
        vault.keyring.delete_password.assert_called_once_with(vault.SERVICE,vault.ACCOUNT)
        item.delete.assert_called_once_with()
        collection.search_items.assert_called_once_with({'xdg:schema':'ir.companyconnect.Credentials','profile':'default'})
    def test_legacy_read_occurs_only_when_new_store_is_empty(self):
        vault=object.__new__(SystemKeyringVault);vault.keyring=mock.Mock();vault.keyring.get_password.return_value='new credentials'
        storage=mock.Mock()
        with mock.patch('core.sys.platform','linux'),mock.patch.dict(sys.modules,{'secretstorage':storage}):self.assertEqual(vault._read(),'new credentials')
        storage.dbus_init.assert_not_called()
if __name__=='__main__':unittest.main()
