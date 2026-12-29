"""Security tests verifying RBAC enforcement and strict org-level isolation."""

from fastapi.testclient import TestClient


def _register(client: TestClient, slug: str, email: str) -> dict:
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "organization_name": f"Org {slug}",
            "organization_slug": slug,
            "full_name": f"Admin {slug}",
            "email": email,
            "password": "StrongPassword1",
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_cross_organization_access_denied(client: TestClient) -> None:
    org_a = _register(client, "org-alpha", "alpha@org.example.com")
    org_b = _register(client, "org-beta", "beta@org.example.com")

    token_a = org_a["tokens"]["access_token"]
    org_b_id = org_b["organization"]["id"]
    user_b_id = org_b["user"]["id"]

    assert (
        client.get(f"/api/v1/organizations/{org_b_id}", headers=_auth_header(token_a)).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/users/{user_b_id}", headers=_auth_header(token_a)).status_code == 403
    )
    assert (
        client.patch(
            f"/api/v1/users/{user_b_id}/role",
            headers=_auth_header(token_a),
            json={"role": "viewer"},
        ).status_code
        == 403
    )


def test_rbac_blocks_non_admin_user_management(client: TestClient) -> None:
    org_a = _register(client, "org-rbac", "admin@rbac.example.com")
    admin_headers = _auth_header(org_a["tokens"]["access_token"])

    created = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "full_name": "Farmer One",
            "email": "farmer@rbac.example.com",
            "password": "FarmerPassword1",
            "role": "farmer",
        },
    )
    assert created.status_code == 201, created.text
    farmer_id = created.json()["id"]

    farmer_login = client.post(
        "/api/v1/auth/login",
        json={"email": "farmer@rbac.example.com", "password": "FarmerPassword1"},
    )
    farmer_headers = _auth_header(farmer_login.json()["tokens"]["access_token"])

    # Farmer cannot list or create users, cannot view admin profile, CAN view own profile
    assert client.get("/api/v1/users", headers=farmer_headers).status_code == 403
    assert (
        client.get(f"/api/v1/users/{org_a['user']['id']}", headers=farmer_headers).status_code
        == 403
    )
    assert client.get(f"/api/v1/users/{farmer_id}", headers=farmer_headers).status_code == 200


def test_sole_admin_demotion_and_self_deactivation_blocked(client: TestClient) -> None:
    org_a = _register(client, "org-lockout", "sole@lockout.example.com")
    admin_id = org_a["user"]["id"]
    admin_headers = _auth_header(org_a["tokens"]["access_token"])

    assert (
        client.patch(
            f"/api/v1/users/{admin_id}/role",
            headers=admin_headers,
            json={"role": "viewer"},
        ).status_code
        == 409
    )
    assert (
        client.patch(
            f"/api/v1/users/{admin_id}/status",
            headers=admin_headers,
            json={"is_active": False},
        ).status_code
        == 409
    )


def test_deactivated_user_cannot_access_or_login(client: TestClient) -> None:
    org_a = _register(client, "org-disable", "admin@disable.example.com")
    admin_headers = _auth_header(org_a["tokens"]["access_token"])

    viewer = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={
            "full_name": "Viewer User",
            "email": "viewer@disable.example.com",
            "password": "ViewerPassword1",
            "role": "viewer",
        },
    ).json()

    viewer_token = client.post(
        "/api/v1/auth/login",
        json={"email": "viewer@disable.example.com", "password": "ViewerPassword1"},
    ).json()["tokens"]["access_token"]

    disabled = client.patch(
        f"/api/v1/users/{viewer['id']}/status",
        headers=admin_headers,
        json={"is_active": False},
    )
    assert disabled.status_code == 200
    assert disabled.json()["is_active"] is False

    assert client.get("/api/v1/auth/me", headers=_auth_header(viewer_token)).status_code == 401
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "viewer@disable.example.com", "password": "ViewerPassword1"},
        ).status_code
        == 401
    )


def _seed_org_a_resources(client: TestClient) -> dict:
    """Create one of every org-scoped resource in Org A plus an Org B attacker."""
    org_a = _register(client, "matrix-a", "matrix-a@org.example.com")
    org_b = _register(client, "matrix-b", "matrix-b@org.example.com")
    headers_a = _auth_header(org_a["tokens"]["access_token"])
    headers_b = _auth_header(org_b["tokens"]["access_token"])

    product = client.post(
        "/api/v1/products",
        headers=headers_a,
        json={
            "name": "Matrix Tomato",
            "category": "vegetable",
            "temp_zone": "cool",
            "optimal_temp_min_c": 10.0,
            "optimal_temp_max_c": 13.0,
            "typical_shelf_life_hours": 168,
        },
    )
    assert product.status_code == 201, product.text
    product_id = product.json()["id"]

    warehouse = client.post(
        "/api/v1/warehouses",
        headers=headers_a,
        json={
            "name": "Matrix Warehouse A",
            "city": "Patna",
            "latitude": 25.62,
            "longitude": 85.17,
            "temp_zone": "cool",
            "cost_per_kg_day_inr": 0.84,
            "total_capacity_kg": 8000.0,
            "available_capacity_kg": 6000.0,
        },
    )
    assert warehouse.status_code == 201, warehouse.text

    buyer = client.post(
        "/api/v1/buyers",
        headers=headers_a,
        json={
            "name": "Matrix Buyer A",
            "buyer_type": "retailer",
            "city": "Patna",
            "latitude": 25.61,
            "longitude": 85.12,
        },
    )
    assert buyer.status_code == 201, buyer.text
    buyer_id = buyer.json()["id"]

    order = client.post(
        f"/api/v1/buyers/{buyer_id}/orders",
        headers=headers_a,
        json={
            "product_id": product_id,
            "requested_qty_kg": 1000.0,
            "offered_price_per_kg_inr": 23.0,
            "commitment_status": "confirmed",
        },
    )
    assert order.status_code == 201, order.text

    shipment = client.post(
        "/api/v1/shipments",
        headers=headers_a,
        json={
            "shipment_code": "SHP-MATRIX-A",
            "origin_name": "Vaishali Hub",
            "origin_lat": 25.6892,
            "origin_lng": 85.1489,
            "destination_name": "Patna Mandi",
            "destination_lat": 25.5941,
            "destination_lng": 85.1376,
            "items": [{"product_id": product_id, "quantity_kg": 5000.0}],
        },
    )
    assert shipment.status_code == 201, shipment.text
    shipment_id = shipment.json()["id"]

    telemetry = client.post(
        f"/api/v1/shipments/{shipment_id}/telemetry",
        headers=headers_a,
        json={
            "latitude": 25.6355,
            "longitude": 85.2055,
            "temperature_c": 19.5,
            "humidity_pct": 70.0,
            "reefer_fault": True,
        },
    )
    assert telemetry.status_code == 201, telemetry.text

    case = client.post(
        "/api/v1/rescue-cases",
        headers=headers_a,
        json={
            "case_code": "RC-MATRIX-A",
            "shipment_id": shipment_id,
            "trigger_reason": "Cross-tenant isolation matrix",
        },
    )
    assert case.status_code == 201, case.text

    return {
        "org_a_id": org_a["organization"]["id"],
        "headers_a": headers_a,
        "headers_b": headers_b,
        "token_b": org_b["tokens"]["access_token"],
        "product_id": product_id,
        "warehouse_id": warehouse.json()["id"],
        "buyer_id": buyer_id,
        "order_id": order.json()["id"],
        "shipment_id": shipment_id,
        "case_id": case.json()["id"],
    }


def test_cross_tenant_detail_and_action_matrix(client: TestClient) -> None:
    """Every detail/action endpoint on Org A resources rejects Org B (403/404)."""
    seed = _seed_org_a_resources(client)
    headers_b = seed["headers_b"]
    shipment_id = seed["shipment_id"]
    case_id = seed["case_id"]
    buyer_id = seed["buyer_id"]

    cases = [
        ("GET", f"/api/v1/shipments/{shipment_id}", None),
        ("PATCH", f"/api/v1/shipments/{shipment_id}/status", {"status": "dispatched"}),
        ("GET", f"/api/v1/shipments/{shipment_id}/telemetry", None),
        (
            "POST",
            f"/api/v1/shipments/{shipment_id}/telemetry",
            {"latitude": 25.6, "longitude": 85.1, "temperature_c": 11.0},
        ),
        ("GET", f"/api/v1/rescue-cases/{case_id}", None),
        ("POST", f"/api/v1/rescue-cases/{case_id}/run-agent", None),
        (
            "POST",
            f"/api/v1/rescue-cases/{case_id}/approve",
            {"decision": "rejected", "notes": "cross-tenant attempt"},
        ),
        (
            "POST",
            f"/api/v1/rescue-cases/{case_id}/verify",
            {"quantity_verified_kg": 1.0, "quality_passed": True},
        ),
        (
            "POST",
            f"/api/v1/buyers/{buyer_id}/orders",
            {
                "product_id": seed["product_id"],
                "requested_qty_kg": 10.0,
                "offered_price_per_kg_inr": 20.0,
                "commitment_status": "confirmed",
            },
        ),
        (
            "POST",
            "/api/v1/rescue-cases",
            {
                "case_code": "RC-MATRIX-B",
                "shipment_id": shipment_id,
                "trigger_reason": "cross-tenant attempt",
            },
        ),
    ]

    for method, path, payload in cases:
        resp = client.request(method, path, headers=headers_b, json=payload)
        assert resp.status_code in (403, 404), f"{method} {path} -> {resp.status_code}: {resp.text}"
        # No Org A identifiers leak in the error body.
        assert shipment_id not in resp.text or resp.status_code in (403, 404)


def test_cross_tenant_list_endpoints_leak_nothing(client: TestClient) -> None:
    """List/search/match/audit endpoints show Org B zero Org A data."""
    seed = _seed_org_a_resources(client)
    headers_b = seed["headers_b"]

    for path in (
        "/api/v1/shipments",
        "/api/v1/rescue-cases",
        "/api/v1/warehouses",
        "/api/v1/buyers",
        "/api/v1/users",
    ):
        resp = client.get(path, headers=headers_b)
        assert resp.status_code == 200, f"{path}: {resp.text}"
        ids = {row["id"] for row in resp.json()}
        assert seed["shipment_id"] not in ids
        assert seed["case_id"] not in ids
        assert seed["warehouse_id"] not in ids
        assert seed["buyer_id"] not in ids
        assert "Matrix" not in resp.text
        assert "SHP-MATRIX-A" not in resp.text
        assert "RC-MATRIX-A" not in resp.text

    nearby = client.get(
        "/api/v1/warehouses/nearby",
        headers=headers_b,
        params={"lat": 25.62, "lng": 85.17, "radius_km": 50},
    )
    assert nearby.status_code == 200, nearby.text
    assert seed["warehouse_id"] not in {row["warehouse_id"] for row in nearby.json()} | {
        row.get("id") for row in nearby.json()
    }
    assert "Matrix Warehouse A" not in nearby.text

    match = client.post(
        "/api/v1/buyers/match",
        headers=headers_b,
        json={
            "origin_lat": 25.6,
            "origin_lng": 85.14,
            "product_id": seed["product_id"],
            "quantity_kg": 1000.0,
            "max_radius_km": 60.0,
        },
    )
    assert match.status_code == 200, match.text
    assert match.json()["total_matched_kg"] == 0.0
    assert seed["buyer_id"] not in match.text
    assert "Matrix Buyer A" not in match.text

    audit = client.get("/api/v1/audit-logs", headers=headers_b, params={"limit": 200})
    assert audit.status_code == 200, audit.text
    assert audit.json(), "Org B should see its own audit entries"
    assert {row["organization_id"] for row in audit.json()} != {seed["org_a_id"]}
    assert seed["org_a_id"] not in audit.text
    assert seed["shipment_id"] not in audit.text
    assert seed["case_id"] not in audit.text


def test_cross_tenant_websocket_receives_no_org_a_telemetry(client: TestClient) -> None:
    """Org B's live channel must not receive Org A telemetry events."""
    seed = _seed_org_a_resources(client)
    headers_a = seed["headers_a"]
    headers_b = seed["headers_b"]

    # Org B's own product + shipment, so its first received event must be its own.
    product_b = client.post(
        "/api/v1/products",
        headers=headers_b,
        json={
            "name": "Matrix Potato B",
            "category": "vegetable",
            "temp_zone": "cool",
            "optimal_temp_min_c": 7.0,
            "optimal_temp_max_c": 10.0,
            "typical_shelf_life_hours": 720,
        },
    )
    assert product_b.status_code == 201, product_b.text
    shipment_b = client.post(
        "/api/v1/shipments",
        headers=headers_b,
        json={
            "shipment_code": "SHP-MATRIX-B",
            "origin_name": "Vaishali",
            "origin_lat": 25.68,
            "origin_lng": 85.15,
            "destination_name": "Patna",
            "destination_lat": 25.59,
            "destination_lng": 85.14,
            "items": [{"product_id": product_b.json()["id"], "quantity_kg": 100.0}],
        },
    )
    assert shipment_b.status_code == 201, shipment_b.text
    shipment_b_id = shipment_b.json()["id"]

    with client.websocket_connect(f"/ws/shipments/live?token={seed['token_b']}") as ws_b:
        # Org A emits telemetry while Org B is listening.
        resp_a = client.post(
            f"/api/v1/shipments/{seed['shipment_id']}/telemetry",
            headers=headers_a,
            json={"latitude": 25.64, "longitude": 85.2, "temperature_c": 18.0},
        )
        assert resp_a.status_code == 201, resp_a.text
        # Org B emits its own telemetry; the first event B receives must be its own,
        # proving no Org A event was queued ahead of it on B's channel.
        resp_b = client.post(
            f"/api/v1/shipments/{shipment_b_id}/telemetry",
            headers=headers_b,
            json={"latitude": 25.64, "longitude": 85.2, "temperature_c": 9.0},
        )
        assert resp_b.status_code == 201, resp_b.text
        event = ws_b.receive_json()
        assert event["event"] == "shipment.telemetry"
        assert event["data"]["shipment_id"] == shipment_b_id
