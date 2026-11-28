package singleton

import (
	"testing"
	"time"

	"github.com/nezhahq/nezha/model"
)

func TestNotificationSnapshotReleasesLocksAndKeepsRecipients(t *testing.T) {
	class := NewEmptyNotificationClassForTest()
	old := &model.Notification{Common: model.Common{ID: 7}, Name: "old"}
	class.Update(old)
	class.UpdateGroup(&model.NotificationGroup{Common: model.Common{ID: 9}, Name: "old group"}, []uint64{7})

	group, recipients := class.notificationRecipients(9)
	updated := make(chan struct{})
	go func() {
		class.Update(&model.Notification{Common: model.Common{ID: 7}, Name: "new"})
		class.UpdateGroup(&model.NotificationGroup{Common: model.Common{ID: 9}, Name: "new group"}, []uint64{7})
		class.DeleteGroup([]uint64{9})
		close(updated)
	}()
	select {
	case <-updated:
	case <-time.After(time.Second):
		t.Fatal("retained notification recipients blocked configuration updates")
	}
	if group != "old group" || len(recipients) != 1 || recipients[0].Name != "old" || recipients[0] != old {
		t.Fatalf("retained notification snapshot changed: group=%q count=%d", group, len(recipients))
	}
	if group, recipients := class.notificationRecipients(9); group != "" || len(recipients) != 0 {
		t.Fatal("deleted group remained in notification snapshot")
	}
}
