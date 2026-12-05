locals {
    # Athena does not accept dashes in database names
    glue_database_name = "${replace(local.prefix, "-", "_")}_catalog"

    # Same columns for the JSON and the Parquet table. The order matches the INSERT ... SELECT of the compaction function
    incident_columns = [
        { name = "incidentid", type = "string" },
        { name = "severity", type = "string" },
        { name = "globalscore", type = "int" },
        { name = "useridentity", type = "string" },
        { name = "sourceipaddress", type = "string" },
        { name = "timestamp", type = "bigint" },
        { name = "firstseen", type = "bigint" },
        { name = "lastseen", type = "bigint" },
        { name = "duration", type = "bigint" },
        { name = "mitretechniques", type = "array<string>" },
        { name = "actionnames", type = "array<string>" },
        { name = "eventcount", type = "bigint" },
        { name = "responsetaken", type = "boolean" },
        { name = "responsesucceeded", type = "boolean" },
        { name = "hourutc", type = "int" }
    ]
}

resource "aws_glue_catalog_database" "catalog" {
    name = local.glue_database_name
}

# The incident_exporter writes one curated JSON line per incident under incidents/day=YYYY-MM-DD/.
# Partition projection lets Athena compute the partitions from the path, so no crawler or ETL job is needed.
# One date partition (not year/month/day): every query must filter on `day`, so Athena only lists the days
# in range instead of every projected partition (a year/month/day layout projects thousands of paths)
resource "aws_glue_catalog_table" "incidents" {
    name = "incidents"
    database_name = aws_glue_catalog_database.catalog.name
    table_type = "EXTERNAL_TABLE"

    parameters = {
        EXTERNAL = "TRUE"
        "projection.enabled" = "true"
        "projection.day.type" = "date"
        "projection.day.format" = "yyyy-MM-dd"
        "projection.day.range" = "2025-01-01,NOW"
        "projection.day.interval" = "1"
        "projection.day.interval.unit" = "DAYS"
        "storage.location.template" = "s3://${aws_s3_bucket.processed.bucket}/incidents/day=$${day}"
    }

    partition_keys {
        name = "day"
        type = "string"
    }

    storage_descriptor {
        location = "s3://${aws_s3_bucket.processed.bucket}/incidents/"
        input_format = "org.apache.hadoop.mapred.TextInputFormat"
        output_format = "org.apache.hadoop.hive.ql.io.HiveIgnoreKeyTextOutputFormat"

        ser_de_info {
            serialization_library = "org.openx.data.jsonserde.JsonSerDe"
        }

        dynamic "columns" {
            for_each = local.incident_columns
            content {
                name = columns.value.name
                type = columns.value.type
            }
        }
    }
}

# Daily compaction of incidents/ into Parquet (see the compaction function). Same columns and the same
# partition projection as the JSON table; the function writes it with INSERT INTO ... SELECT.
# Queries must keep a literal `day` filter here too
resource "aws_glue_catalog_table" "incidents_parquet" {
    name = "incidents_parquet"
    database_name = aws_glue_catalog_database.catalog.name
    table_type = "EXTERNAL_TABLE"

    parameters = {
        EXTERNAL = "TRUE"
        "parquet.compression" = "SNAPPY"
        "projection.enabled" = "true"
        "projection.day.type" = "date"
        "projection.day.format" = "yyyy-MM-dd"
        "projection.day.range" = "2025-01-01,NOW"
        "projection.day.interval" = "1"
        "projection.day.interval.unit" = "DAYS"
        "storage.location.template" = "s3://${aws_s3_bucket.processed.bucket}/parquet/day=$${day}"
    }

    partition_keys {
        name = "day"
        type = "string"
    }

    storage_descriptor {
        location = "s3://${aws_s3_bucket.processed.bucket}/parquet/"
        input_format = "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat"
        output_format = "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat"

        ser_de_info {
            serialization_library = "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe"
        }

        dynamic "columns" {
            for_each = local.incident_columns
            content {
                name = columns.value.name
                type = columns.value.type
            }
        }
    }
}
