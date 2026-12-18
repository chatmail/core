import os
import subprocess
import time
from email.utils import formatdate
from pathlib import Path

import pytest

from deltachat_rpc_client import DeltaChat, EventType, Rpc


def test_install_venv_and_use_other_core(tmp_path, get_core_python_env):
    python, rpc_server_path = get_core_python_env("2.24.0")
    subprocess.check_call([python, "-m", "pip", "install", "deltachat-rpc-server==2.24.0"])
    rpc = Rpc(accounts_dir=tmp_path.joinpath("accounts"), rpc_server_path=rpc_server_path)

    with rpc:
        dc = DeltaChat(rpc)
        assert dc.rpc.get_system_info()["deltachat_core_version"] == "v2.24.0"


@pytest.mark.parametrize("version", ["2.50.0"])
def test_qr_setup_contact(acf, alice_and_remote_bob, version) -> None:
    """Test other-core Bob profile can do securejoin with Alice on current core."""
    alice, alice_contact_bob, remote_eval = alice_and_remote_bob(version)

    qr_code = alice.get_qr_code()
    remote_eval(f"bob.secure_join({qr_code!r})")
    alice.wait_for_securejoin_inviter_success()

    remote_eval("bob.wait_for_securejoin_joiner_success()")

    # The old core still marks Alice as verified, so the handshake is unchanged on the wire.
    assert remote_eval("bob_contact_alice.get_snapshot().is_verified")

    # Test that Bob can also scan a QR code
    # of Alice for which the key is not known yet.
    # For the test above Bob already knew the key from a vCard.
    alice2 = acf.get_online_account()
    qr_code = alice2.get_qr_code()
    remote_eval(f"bob.secure_join({qr_code!r})")
    remote_eval("bob.wait_for_securejoin_joiner_success()")
    alice2.wait_for_securejoin_inviter_success()


@pytest.mark.parametrize("version", ["2.50.0"])
def test_qr_setup_contact_multitransport(acf, alice_and_remote_bob, version) -> None:
    """Test other-core Bob profile can do securejoin with Alice on current core, with multiple transports."""
    alice, alice_contact_bob, remote_eval = alice_and_remote_bob(version)
    relay_qr = acf.get_account_qr()
    alice.add_transport_from_qr(relay_qr)
    alice.add_transport_from_qr(relay_qr)

    qr_code = alice.get_qr_code()
    remote_eval(f"bob.secure_join({qr_code!r})")
    alice.wait_for_securejoin_inviter_success()

    remote_eval("bob.wait_for_securejoin_joiner_success()")

    # The old core still marks Alice as verified, so the handshake is unchanged on the wire.
    assert remote_eval("bob_contact_alice.get_snapshot().is_verified")


def test_send_and_receive_message(alice_and_remote_bob) -> None:
    """Test other-core Bob profile can send a message to Alice on current core."""
    alice, alice_contact_bob, remote_eval = alice_and_remote_bob("2.50.0")

    remote_eval("bob_contact_alice.create_chat().send_text('hello')")

    msg = alice.wait_for_incoming_msg()
    assert msg.get_snapshot().text == "hello"


def test_send_attachment_to_old_core(alice_and_remote_bob, tmp_path) -> None:
    """Test sending an attachment to old core."""
    alice, alice_contact_bob, remote_eval = alice_and_remote_bob("2.50.0")

    data = os.urandom(100)
    path = tmp_path / "data.bin"
    path.write_bytes(data)
    alice_chat = alice_contact_bob.create_chat()
    alice_chat.send_file(str(path))
    received_file = remote_eval("bob.wait_for_incoming_msg().get_snapshot().file")
    received_data = Path(received_file).read_bytes()
    assert received_data == data


def test_send_attachment_from_old_core(alice_and_remote_bob, tmp_path) -> None:
    """Test sending an attachment from old core."""
    alice, alice_contact_bob, remote_eval = alice_and_remote_bob("2.50.0")

    data = os.urandom(100)
    path = tmp_path / "data.bin"
    path.write_bytes(data)
    remote_eval("locals().update(bob_chat=bob_contact_alice.create_chat())")
    remote_eval(f"bob_chat.send_file({str(path)!r})")
    snapshot = alice.wait_for_incoming_msg().get_snapshot()
    received_data = Path(snapshot.file).read_bytes()
    assert received_data == data


def test_old_core_mdn(alice_and_remote_bob) -> None:
    """Test that old core can send a read receipt that we can receive."""
    alice, alice_contact_bob, remote_eval = alice_and_remote_bob("2.50.0")

    # Create chat with Alice so the message does not arrive as contact request.
    remote_eval("bob_contact_alice.create_chat()")

    alice_chat = alice_contact_bob.create_chat()
    alice_chat.send_text("Hello!")
    remote_eval("bob.wait_for_incoming_msg().mark_seen()")
    alice.wait_for_event(EventType.MSG_READ)


def test_second_device(acf, alice_and_remote_bob) -> None:
    """Test setting up current version as a second device for old version."""
    _alice, alice_contact_bob, remote_eval = alice_and_remote_bob("2.23.0")

    remote_eval("locals().setdefault('future', bob._rpc.provide_backup.future(bob.id))")
    qr = remote_eval("bob._rpc.get_backup_qr(bob.id)")
    new_account = acf.get_unconfigured_account()
    new_account._rpc.get_backup(new_account.id, qr)
    remote_eval("locals()['future']()")

    assert new_account.get_config("addr") == remote_eval("bob.get_config('addr')")


def test_old_device_delete_transport(acf, alice_and_remote_bob) -> None:
    """Test setting up old core as the second device for the new core and deleting a transport.

    Old core unfortunately expects that deprecated configured_addr config value is set
    and fails to delete a transport otherwise. The test makes sure new core sets some configured_addr
    for backwards compatibility."""
    alice, _alice_contact_bob, remote_eval = alice_and_remote_bob("2.62.0")

    alice.set_config("displayname", "Alice123")
    qr = acf.get_account_qr()
    alice.add_transport_from_qr(qr)

    alice_provide_backup_future = alice._rpc.provide_backup.future(alice.id)
    qr = alice._rpc.get_backup_qr(alice.id)

    remote_eval("locals().setdefault('new_account', bob.manager.add_account())")
    remote_eval(f"new_account._rpc.get_backup(new_account.id, {qr!r})")
    alice_provide_backup_future()

    assert alice.get_config("displayname") == remote_eval("new_account.get_config('displayname')")

    first_transport_addr = alice.list_transports()[0]["addr"]
    remote_eval(f"new_account.delete_transport({first_transport_addr!r})")


@pytest.mark.parametrize("replace_relay", [False, True], ids=["add", "replace"])
def test_keyupdate_against_core_2_50(acf, alice_and_remote_bob, replace_relay):
    """Test 2.48 Bob learns a relay change of Alice from a keyupdate, and is shown nothing."""
    alice, alice_contact_bob, remote_eval = alice_and_remote_bob("2.50.0")

    def bob_sees():
        return remote_eval(
            "{'chats': len(bob.get_chatlist()),"
            " 'fresh': len(bob._rpc.get_fresh_msgs(bob.id)),"
            " 'contacts': len(bob.get_contacts()),"
            " 'alice_chat': bob._rpc.get_chat_id_by_contact_id(bob.id, bob_contact_alice.id) or 0}",
        )

    # Keyupdates go to contacts who plausibly hold our key:
    # an accepted chat alone is not enough, a message must have flowed.
    alice_chat = alice_contact_bob.create_chat()
    alice.set_config("keyupdate_debounce", "1")
    alice_chat.send_text("hi")
    assert remote_eval("bob.wait_for_incoming_msg().get_snapshot().text") == "hi"
    before = bob_sees()

    # Certificate merging keeps the newest direct key signature,
    # and signature timestamps have one-second resolution:
    # without waiting, the re-signed key can tie with the copy Bob holds, keeping his.
    time.sleep(2)
    old_addr = alice.list_transports()[0]["addr"]
    alice.add_transport_from_qr(acf.get_account_qr())
    new_addr = alice.list_transports()[1]["addr"]
    if replace_relay:
        alice.delete_transport(old_addr)
    alice.bring_online()

    for _ in range(60):
        if new_addr in remote_eval("bob_contact_alice.get_encryption_info()"):
            break
        time.sleep(1)
    else:
        pytest.fail("Bob never received the keyupdate")

    # It also leaves no trace: no chat with Alice, no message anywhere,
    # and no address-contact for the address it was sent from.
    assert bob_sees() == before

    if replace_relay:
        remote_eval("bob_contact_alice.create_chat().send_text('hello after replacement')")
        assert alice.wait_for_incoming_msg().get_snapshot().text == "hello after replacement"


def test_upgrade_keeps_unencrypted_msgs_on_server(alice_and_remote_bob, direct_imap, request) -> None:
    """Test that after an upgrade from an old core where `force_encryption` was off,
    unencrypted messages downloaded before the upgrade are not deleted from the server.
    Also, test that undecryptable messages are not deleted."""
    alice, alice_contact_bob, remote_eval = alice_and_remote_bob("2.69.0")
    alice_chat = alice_contact_bob.create_chat()
    remote_eval("bob_contact_alice.create_chat()")
    remote_eval("bob.set_config('force_encryption', '0')")
    assert remote_eval("bob.get_config('bcc_self')") == "0"

    bob_transport = remote_eval("bob.list_transports()[0]")
    bob_imap = direct_imap(None, bob_transport["addr"], bob_transport["password"])

    def server_message_ids():
        bob_imap.select_folder("INBOX")
        return {msg.obj["Message-ID"] for msg in bob_imap.get_all_messages()}

    unencrypted_id = "<unencrypted@example.org>"
    bob_imap.append(
        "INBOX",
        f"""
        From: Charlie <charlie@example.org>
        To: {bob_transport["addr"]}
        Subject: Hello
        Message-ID: {unencrypted_id}
        Date: {formatdate()}
        Content-Type: text/plain

        Hello from another email app
        """,
    )
    remote_eval("bob.wait_for_incoming_msg()")

    # The old core deletes the encrypted message, but keeps the unencrypted one
    alice_chat.send_text("before upgrade")
    assert remote_eval("bob.wait_for_incoming_msg().get_snapshot().text") == "before upgrade"
    remote_eval("bob.wait_for_event('ImapMessageDeleted')")
    assert unencrypted_id in server_message_ids()

    remote_eval("bob._rpc.close()")

    # Bob upgrades Delta Chat,
    # the unencrypted message should still not be deleted
    with Rpc(accounts_dir=remote_eval.accounts_dir) as rpc:
        [bob] = DeltaChat(rpc).get_all_accounts()
        bob.start_io()

        # Encrypted to a key that Bob doesn't have:
        undecryptable_path = request.path.parent.parent.parent.joinpath(
            "test-data/message/thunderbird_encrypted_unsigned.eml",
        )
        undecryptable_id = "<1e87b947-d7be-1ebd-e374-e22ebaa5e00a@example.net>"
        bob_imap.conn.append(undecryptable_path.read_bytes(), "INBOX")

        alice_chat.send_text("after upgrade")
        assert bob.wait_for_incoming_msg().get_snapshot().text == "after upgrade"
        bob.wait_for_event(EventType.IMAP_MESSAGE_DELETED)
        bob._rpc.wait_for_all_work_done(bob.id)
        assert unencrypted_id in server_message_ids()
        assert undecryptable_id in server_message_ids()


class LocalSide:
    """Alice on the core under test."""

    def __init__(self, account, peer_contact):
        self.account = account
        self.peer_contact = peer_contact
        self.chat = None

    def make_qr(self, invite):
        if invite == "group":
            self.chat = self.account.create_group("Group")
        elif invite == "broadcast":
            self.chat = self.account.create_broadcast("Channel")
        return self.chat.get_qr_code() if self.chat else self.account.get_qr_code()

    def join(self, qr):
        self.account.secure_join(qr)

    def wait_inviter(self):
        self.account.wait_for_securejoin_inviter_success()

    def wait_joiner(self):
        self.account.wait_for_securejoin_joiner_success()

    def send_text(self, text):
        chat = self.chat or self.peer_contact.create_chat()
        chat.send_text(text)

    def next_text(self):
        return self.account.wait_for_incoming_msg().get_snapshot().text


class RemoteSide:
    """Bob on the other core, driven through remote_eval."""

    def __init__(self, remote_eval):
        self.remote_eval = remote_eval
        self.chat = None

    def make_qr(self, invite):
        if invite == "contact":
            return self.remote_eval("bob.get_qr_code()")
        create = {"group": "bob.create_group('Group')", "broadcast": "bob.create_broadcast('Channel')"}[invite]
        self.remote_eval(f"locals().update(chat={create})")
        self.chat = "chat"
        return self.remote_eval("chat.get_qr_code()")

    def join(self, qr):
        self.remote_eval(f"bob.secure_join({qr!r})")

    def wait_inviter(self):
        self.remote_eval("bob.wait_for_securejoin_inviter_success()")

    def wait_joiner(self):
        self.remote_eval("bob.wait_for_securejoin_joiner_success()")

    def send_text(self, text):
        chat = self.chat or "bob_contact_alice.create_chat()"
        self.remote_eval(f"{chat}.send_text({text!r})")

    def next_text(self):
        return self.remote_eval("bob.wait_for_incoming_msg().get_snapshot().text")


@pytest.mark.parametrize("version", ["2.50.0"])
@pytest.mark.parametrize("invite", ["contact", "group", "broadcast"])
@pytest.mark.parametrize("remote_invites", [False, True], ids=["local-invites", "remote-invites"])
def test_securejoin_invite(alice_and_remote_bob, version, invite, remote_invites):
    """Every invite link type works with either core as the inviter."""
    alice, alice_contact_bob, remote_eval = alice_and_remote_bob(version)
    local = LocalSide(alice, alice_contact_bob)
    remote = RemoteSide(remote_eval)
    inviter, joiner = (remote, local) if remote_invites else (local, remote)

    joiner.join(inviter.make_qr(invite))
    joiner.wait_joiner()
    inviter.wait_inviter()
    # Group and broadcast joins add an info message first.
    if invite != "contact":
        joiner.next_text()

    inviter.send_text("hello")
    assert joiner.next_text() == "hello"
