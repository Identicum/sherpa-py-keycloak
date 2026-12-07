#!/usr/bin/env python3

import os
import sys
from sherpa.utils.basics import Logger
from sherpa.utils.basics import Properties


sys.path.insert(0, './sherpa/keycloak/')
from keycloak_lib import SherpaKeycloakAdmin


def main(arguments):
	properties = Properties("./testing/local.properties", "./testing/local.properties")
	logger = Logger(os.path.basename(__file__), properties.get("log_level"), "./testing/test_organizations.log")
	run(logger, properties)
	logger.info("{} finished.".format(os.path.basename(__file__)))


def run(logger, properties):
	custom_realm = properties.get("custom_realm")
	logger.info("Connecting to custom realm: {}", custom_realm)
	custom_admin = SherpaKeycloakAdmin(logger=logger, properties=properties, server_url=properties.get("keycloak_base_url"), username=properties.get("keycloak_user"), password=properties.get("keycloak_password"), user_realm_name="master", realm_name=custom_realm)

	test_get_organization_id(logger, custom_admin)

	custom_admin.sherpa_add_user_to_organization(username="user1", organization_alias="sherpa")
	custom_admin.sherpa_add_user_to_organization(username="user2", organization_alias="sherpa")
	custom_admin.sherpa_add_user_to_organization(username="user2", organization_alias="sherpa")
	custom_admin.sherpa_add_user_to_organization(username="user3", organization_alias="identicum")
	custom_admin.sherpa_add_user_to_organization(username="user4", organization_alias="identicum")


def check(logger, description, condition):
	if condition:
		logger.info("PASS: {}", description)
	else:
		logger.error("FAIL: {}", description)
	return condition


def test_get_organization_id(logger, custom_admin):
	# Organizations defined in ./testing/objects/testrealm/organizations
	organizations = [
		{"name": "Identicum S.A.", "alias": "identicum"},
		{"name": "Sherpa LLC", "alias": "sherpa"},
	]
	results = []

	for organization in organizations:
		id_by_name = custom_admin.sherpa_get_organization_id(organization_name=organization["name"])
		id_by_alias = custom_admin.sherpa_get_organization_id(organization_alias=organization["alias"])
		logger.debug("Organization '{}': id_by_name: {}, id_by_alias: {}", organization["name"], id_by_name, id_by_alias)
		results.append(check(logger, "found by name '{}'".format(organization["name"]), id_by_name is not None))
		results.append(check(logger, "found by alias '{}'".format(organization["alias"]), id_by_alias is not None))
		results.append(check(logger, "same id by name and alias for '{}'".format(organization["alias"]), id_by_name == id_by_alias))

	id_identicum = custom_admin.sherpa_get_organization_id(organization_alias="identicum")
	id_sherpa = custom_admin.sherpa_get_organization_id(organization_alias="sherpa")
	results.append(check(logger, "different organizations have different ids", id_identicum != id_sherpa))

	# Searching by name must be exact: no partial matches, and the alias is not a name
	results.append(check(logger, "partial name 'Identicum' not found", custom_admin.sherpa_get_organization_id(organization_name="Identicum") is None))
	results.append(check(logger, "alias 'sherpa' used as name not found", custom_admin.sherpa_get_organization_id(organization_name="sherpa") is None))
	results.append(check(logger, "name 'Sherpa LLC' used as alias not found", custom_admin.sherpa_get_organization_id(organization_alias="Sherpa LLC") is None))
	results.append(check(logger, "non-existent name not found", custom_admin.sherpa_get_organization_id(organization_name="Non Existent Org") is None))
	results.append(check(logger, "non-existent alias not found", custom_admin.sherpa_get_organization_id(organization_alias="non-existent-org") is None))

	# Exactly one of name or alias must be provided (the errors below are logged on purpose)
	for description, kwargs in [
		("both name and alias raises ValueError", {"organization_name": "Sherpa LLC", "organization_alias": "sherpa"}),
		("neither name nor alias raises ValueError", {}),
	]:
		try:
			custom_admin.sherpa_get_organization_id(**kwargs)
			results.append(check(logger, description, False))
		except ValueError:
			results.append(check(logger, description, True))

	logger.info("test_get_organization_id: {} of {} checks passed", results.count(True), len(results))


if __name__ == "__main__":
	sys.exit(main(sys.argv[1:]))
