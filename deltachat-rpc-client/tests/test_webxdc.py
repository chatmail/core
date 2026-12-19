from deltachat_rpc_client import EventType


def test_webxdc(acf, rpcdata) -> None:
    alice, bob = acf.get_online_accounts(2)

    alice_contact_bob = alice.create_contact(bob, "Bob")
    alice_chat_bob = alice_contact_bob.create_chat()
    alice_chat_bob.send_message(text="Let's play chess!", file=rpcdata.get_path("webxdc/chess.xdc"))

    event = bob.wait_for_incoming_msg_event()
    bob_chat_alice = bob.get_chat_by_id(event.chat_id)
    message = bob.get_message_by_id(event.msg_id)

    webxdc_info = message.get_webxdc_info()
    assert webxdc_info == {
        "document": None,
        "icon": "icon.png",
        "internetAccess": False,
        "name": "Chess Board",
        "sourceCodeUrl": None,
        "summary": None,
        "selfAddr": webxdc_info["selfAddr"],
        "isAppSender": False,
        "isBroadcast": False,
        "sendUpdateInterval": 1000,
        "sendUpdateMaxSize": 2**20 * (30 - 1) * 3 // 4,
    }

    status_updates = message.get_webxdc_status_updates()
    assert status_updates == []

    bob_chat_alice.accept()
    message.send_webxdc_status_update({"payload": 42}, "")
    message.send_webxdc_status_update({"payload": "Second update"}, "description")

    status_updates = message.get_webxdc_status_updates()
    assert status_updates == [
        {"payload": 42, "serial": 1, "max_serial": 2},
        {"payload": "Second update", "serial": 2, "max_serial": 2},
    ]

    status_updates = message.get_webxdc_status_updates(1)
    assert status_updates == [
        {"payload": "Second update", "serial": 2, "max_serial": 2},
    ]


def test_webxdc_insert_lots_of_updates(acf, rpcdata) -> None:
    alice, bob = acf.get_online_accounts(2)

    alice_contact_bob = alice.create_contact(bob, "Bob")
    alice_chat_bob = alice_contact_bob.create_chat()
    message = alice_chat_bob.send_message(text="Let's play chess!", file=rpcdata.get_path("webxdc/chess.xdc"))

    for i in range(2000):
        message.send_webxdc_status_update({"payload": str(i)}, "description")


def test_webxdc_broadcast_channel(acf, rpcdata):
    alice, bob, fiona = acf.get_online_accounts(3)

    alice_chat = alice.create_broadcast("Channel")
    qr_code = alice_chat.get_qr_code()
    for subscriber in (bob, fiona):
        subscriber.secure_join(qr_code)
    for subscriber in (bob, fiona):
        alice.wait_for_securejoin_inviter_success()
        subscriber.wait_for_securejoin_joiner_success()
        assert subscriber.wait_for_incoming_msg().get_snapshot().text == "You joined the channel."

    some_app_path = rpcdata.get_path("webxdc/chess.xdc")
    alice_app = alice_chat.send_message(file=some_app_path)
    bob_app = bob.wait_for_incoming_msg()
    fiona_app = fiona.wait_for_incoming_msg()
    bob_info = bob_app.get_webxdc_info()
    assert bob_info["isBroadcast"]
    assert not bob_info["isAppSender"]

    def wait_for_payload(account, app, payload):
        while payload not in [update["payload"] for update in app.get_webxdc_status_updates()]:
            account.wait_for_event(EventType.WEBXDC_STATUS_UPDATE)

    bob_update = {"payload": "Bob payload", "info": "Bob info", "document": "Bob document", "summary": "Bob summary"}
    bob_app.send_webxdc_status_update(bob_update, "")
    wait_for_payload(alice, alice_app, "Bob payload")

    # Neither resending the app nor the owner's next update relays Bob's update.
    alice_app.resend()
    alice_app.send_webxdc_status_update({"payload": "Alice payload"}, "")
    wait_for_payload(bob, bob_app, "Alice payload")
    wait_for_payload(fiona, fiona_app, "Alice payload")
    assert [update["payload"] for update in fiona_app.get_webxdc_status_updates()] == ["Alice payload"]

    for account, app in ((alice, alice_app), (bob, bob_app)):
        info = app.get_webxdc_info()
        assert (info["document"], info["summary"]) == (None, None)
        chat = account.get_chat_by_id(app.get_snapshot().chat_id)
        assert "Bob info" not in [msg.get_snapshot().text for msg in chat.get_messages()]
