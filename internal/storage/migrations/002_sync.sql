CREATE TABLE devices (
 id TEXT PRIMARY KEY, name TEXT NOT NULL,
 token_hash BLOB NOT NULL UNIQUE CHECK(length(token_hash)=32),
 created_at INTEGER NOT NULL, last_seen_at INTEGER, revoked_at INTEGER
);
CREATE TABLE stagings (
 id TEXT PRIMARY KEY, group_id TEXT NOT NULL, generation TEXT NOT NULL,
 parent TEXT, created_by TEXT NOT NULL REFERENCES devices(id), created_at INTEGER NOT NULL
);
CREATE TABLE blocks (
 staging TEXT NOT NULL REFERENCES stagings(id) ON DELETE CASCADE,
 idx INTEGER NOT NULL CHECK(idx>=0 AND idx<256),
 body BLOB NOT NULL CHECK(length(body)<=262144), PRIMARY KEY(staging,idx)
);
CREATE TABLE generations (
 id TEXT PRIMARY KEY, group_id TEXT NOT NULL, parent TEXT,
 staging TEXT NOT NULL UNIQUE REFERENCES stagings(id),
 block_count INTEGER NOT NULL CHECK(block_count>=0 AND block_count<=256),
 committed_at INTEGER NOT NULL, revision INTEGER NOT NULL UNIQUE CHECK(revision>0)
);
CREATE TABLE packets (
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 generation TEXT NOT NULL REFERENCES generations(id), object_id TEXT NOT NULL,
 device TEXT NOT NULL REFERENCES devices(id), body BLOB NOT NULL CHECK(length(body)<=1048576),
 created_at INTEGER NOT NULL, revision INTEGER NOT NULL UNIQUE CHECK(revision>0),
 UNIQUE(generation,object_id)
);
CREATE INDEX stagings_created_at ON stagings(created_at);
CREATE INDEX packets_generation_seq ON packets(generation,seq);
INSERT INTO meta VALUES ('revision','0');
PRAGMA user_version=2;
