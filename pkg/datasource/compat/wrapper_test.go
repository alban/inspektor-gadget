// Copyright 2026 The Inspektor Gadget authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package compat

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
)

func TestGetBootTimestamp(t *testing.T) {
	ds, err := datasource.New(datasource.TypeSingle, "test")
	require.NoError(t, err)
	mntns, err := ds.AddField("mntns_id", api.Kind_Uint64, datasource.WithTags(MntNsIdType))
	require.NoError(t, err)
	// Another timestamp field first: timestamp_raw must be preferred.
	start, err := ds.AddField("start_raw", api.Kind_Uint64, datasource.WithTags(TimestampIdType))
	require.NoError(t, err)
	ts, err := ds.AddField("timestamp_raw", api.Kind_Uint64, datasource.WithTags(TimestampIdType))
	require.NoError(t, err)

	base, err := WrapAccessors(ds, mntns, nil)
	require.NoError(t, err)
	base.timestampAccessor = timestampField(ds)

	p, err := ds.NewPacketSingle()
	require.NoError(t, err)
	require.NoError(t, start.PutUint64(p, 1))
	ev := &EventWrapper{EventWrapperBase: base, Data: p}

	_, ok := ev.GetBootTimestamp()
	require.False(t, ok, "a zero timestamp means none")

	require.NoError(t, ts.PutUint64(p, 42))
	v, ok := ev.GetBootTimestamp()
	require.True(t, ok)
	require.Equal(t, uint64(42), v)

	noTs, err := datasource.New(datasource.TypeSingle, "no-timestamp")
	require.NoError(t, err)
	require.Nil(t, timestampField(noTs))
	_, ok = (&EventWrapper{EventWrapperBase: &EventWrapperBase{}}).GetBootTimestamp()
	require.False(t, ok)
}
