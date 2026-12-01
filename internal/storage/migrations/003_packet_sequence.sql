-- Rebuild rather than UPDATE primary keys in-place: old seq values may overlap
-- another row's revision. Revision is unique and is the protocol packet sequence.
CREATE TABLE packets_v3 (
 seq INTEGER PRIMARY KEY,
 generation TEXT NOT NULL REFERENCES generations(id), object_id TEXT NOT NULL,
 device TEXT NOT NULL REFERENCES devices(id), body BLOB NOT NULL CHECK(length(body)<=1048576),
 created_at INTEGER NOT NULL, revision INTEGER NOT NULL UNIQUE CHECK(revision>0 AND seq=revision),
 UNIQUE(generation,object_id)
);
INSERT INTO packets_v3 SELECT revision,generation,object_id,device,body,created_at,revision FROM packets;
DROP TABLE packets;
ALTER TABLE packets_v3 RENAME TO packets;
CREATE INDEX packets_generation_seq ON packets(generation,seq);
PRAGMA user_version=3;
