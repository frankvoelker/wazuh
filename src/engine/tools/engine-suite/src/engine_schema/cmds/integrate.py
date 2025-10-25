from pathlib import Path

from engine_schema.generate import generate
import shared.resource_handler as rs
from shared.default_settings import Constants as DefaultSettings
from ._types import update_types_file

DEFAULT_INDEXER_DIR = '/etc/filebeat/'
DEFAULT_FIELDS_DIR = '/home/vagrant/engine/wazuh/src/engine/ruleset/schemas/'


def run(args, resource_handler: rs.ResourceHandler):
    """Execute the integrate sub-command, applying the schema to an Engine instance."""

    wcs_path = args['wcs_path']
    allowed_fields_path = args['allowed_fields_path']
    api_socket = args['api_sock']
    indexer_path = args['indexer_dir']
    fields_dir = Path(args['schema_dir'])
    types_output = args.get('types_output')

    decoder_fields_schema, rule_fields_schema, jmappings, jlogpar, jengine = generate(
        wcs_path, resource_handler, allowed_fields_path)

    # Apply changes to Engine instance
    print(f'Overriding wazuh-template.json in {indexer_path}...')
    resource_handler.save_file(
        indexer_path, 'wazuh-template', jmappings, rs.Format.JSON)
    # Update logpar_types in the catalog
    print('Updating logpar configuration...')
    resource_handler.update_catalog_file(
        api_socket, 'schema', 'schema/wazuh-logpar-types/0', jlogpar, rs.Format.JSON)
    # Update schema
    # TODO Update in catalog also when the Engine is updated to handle schemas
    print(f'Overriding fields.json in {fields_dir}...')
    resource_handler.save_file(
        str(fields_dir), 'fields', decoder_fields_schema, rs.Format.JSON)
    if types_output is not None:
        update_types_file(jmappings, types_output)
    # Update engine-schema in the catalog
    print('Updating engine-schema configuration...')
    resource_handler.update_catalog_file(
        api_socket, 'schema', 'schema/engine-schema/0', jengine, rs.Format.JSON)

    print('Success.')

    print('Restart the manager to make changes effective, run:')
    print('     systemctl restart wazuh-manager')


def configure(subparsers):
    """Configure the console arguments of the integrate sub-command."""

    parser_integrate = subparsers.add_parser(
        'integrate', help='Generate the schema and associated configuration and apply them to an Engine instance')

    parser_integrate.add_argument('--wcs-path', type=str, required=True,
                                  help='Path to the Wazuh Common Schema (wcs_flat.yml) YAML file.')

    parser_integrate.add_argument('--allowed-fields-path', type=str, required=True,
                                  help='Path to the allowed fields JSON file used to filter the generated schema.')

    parser_integrate.add_argument('--api-sock', type=str, default=DefaultSettings.SOCKET_PATH,
                                  help=f'[default="{DefaultSettings.SOCKET_PATH}"] Engine instance API socket path')

    parser_integrate.add_argument('--indexer-dir', type=str, default=DEFAULT_INDEXER_DIR,
                                  help=f'[default="{DEFAULT_INDEXER_DIR}"] Path to directory where the wazuh-template.json indexer file is located')

    parser_integrate.add_argument('--schema-dir', type=str, default=DEFAULT_FIELDS_DIR,
                                  help=f'[default="{DEFAULT_FIELDS_DIR}"] Path to the director where the fields.json schema file is located')

    parser_integrate.add_argument('--types-output', type=Path, default=None,
                                  help='Optional path to write the list of ECS field types.')

    parser_integrate.set_defaults(func=run)
