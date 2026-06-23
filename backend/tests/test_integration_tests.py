from fastapi.testclient import TestClient

import main


def test_catalog_and_safe_suites_in_mock_mode():
    previous_mock_all = main.settings.mock_all
    previous_side_effects = main.settings.allow_side_effect_tests
    main.settings.mock_all = True
    main.settings.allow_side_effect_tests = False
    try:
        with TestClient(main.app) as client:
            for service in ("mikrotik", "wazuh", "crowdsec", "glpi", "suricata", "telegram", "geoip"):
                catalog = client.get(f"/api/integrations/{service}/tests")
                assert catalog.status_code == 200
                assert catalog.json()["data"]["tests"]

                suite = client.post(f"/api/integrations/{service}/suite")
                assert suite.status_code == 200
                assert suite.json()["data"]["failed"] == 0
    finally:
        main.settings.mock_all = previous_mock_all
        main.settings.allow_side_effect_tests = previous_side_effects


def test_active_test_requires_server_flag_and_confirmation():
    previous_mock_all = main.settings.mock_all
    previous_side_effects = main.settings.allow_side_effect_tests
    main.settings.mock_all = True
    main.settings.allow_side_effect_tests = False
    try:
        with TestClient(main.app) as client:
            missing_confirmation = client.post(
                "/api/integrations/mikrotik/tests/ping/run",
                json={"params": {"address": "8.8.8.8"}, "confirm_side_effects": False},
            )
            assert missing_confirmation.status_code == 409

            disabled = client.post(
                "/api/integrations/mikrotik/tests/ping/run",
                json={"params": {"address": "8.8.8.8"}, "confirm_side_effects": True},
            )
            assert disabled.status_code == 403
    finally:
        main.settings.mock_all = previous_mock_all
        main.settings.allow_side_effect_tests = previous_side_effects


def test_geoip_invalid_input_is_a_controlled_success():
    previous_mock_all = main.settings.mock_all
    main.settings.mock_all = True
    try:
        with TestClient(main.app) as client:
            response = client.post(
                "/api/integrations/geoip/tests/invalid_lookup/run",
                json={"params": {}, "confirm_side_effects": False},
            )
            assert response.status_code == 200
            result = response.json()["data"]
            assert result["status"] == "mock"
            assert result["data"]["crashed"] is False
            assert "IP inválida" in result["data"]["controlled_error"]
    finally:
        main.settings.mock_all = previous_mock_all
