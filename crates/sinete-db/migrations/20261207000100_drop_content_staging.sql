-- Decision record G13: the Edge records only metadata of portal traffic, never
-- content. The table that staged encrypted request and response bodies for
-- upload to S3 has no writer and no reader left, so it goes, with its index and
-- the grants of the edge and console roles. Any rows still in it are staged
-- bodies of earlier releases and are deleted with it; there is no user data to
-- carry over (decision record G5).
--
-- The ledger keeps what it always held: the metadata events. The Edge appends
-- those with the grants it already has.

DROP TABLE content_staging;
