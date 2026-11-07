package boltcat

// GetMany preserves the ordinary namespace/virtual-export semantics of Get.
// Exposing the batch contract lets Store perform grouped discovery once for
// the whole key set instead of once per missing key on this local backend.
func (t *tx) GetMany(bucket string, keys [][]byte) (map[string][]byte, error) {
	values := make(map[string][]byte)
	for _, key := range keys {
		value, err := t.Get(bucket, key)
		if err != nil {
			return nil, err
		}
		if value != nil {
			values[string(key)] = value
		}
	}
	return values, nil
}
