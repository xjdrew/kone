package desktop

import (
	"errors"
	"time"

	"github.com/xjdrew/kone/pkg/connectionhealth"
)

type healthOwner interface {
	HealthData(connectionhealth.Query) (connectionhealth.State, error)
	HealthAction(connectionhealth.Action) (connectionhealth.Incident, error)
}

func (s *helperService) Health(q connectionhealth.Query, reply *connectionhealth.State) error {
	engine, err := s.current()
	if err != nil {
		return err
	}
	owner, ok := engine.(healthOwner)
	if !ok {
		return errors.New("health unavailable")
	}
	*reply, err = owner.HealthData(q)
	return err
}
func (s *helperService) HealthAction(a connectionhealth.Action, reply *connectionhealth.Incident) error {
	engine, err := s.current()
	if err != nil {
		return err
	}
	owner, ok := engine.(healthOwner)
	if !ok {
		return errors.New("health unavailable")
	}
	*reply, err = owner.HealthAction(a)
	return err
}
func (e *RemoteEngine) HealthData(q connectionhealth.Query) (connectionhealth.State, error) {
	var reply connectionhealth.State
	err := e.call("Health", q, &reply, 3*time.Second)
	return reply, err
}
func (e *RemoteEngine) HealthAction(a connectionhealth.Action) (connectionhealth.Incident, error) {
	var reply connectionhealth.Incident
	err := e.call("HealthAction", a, &reply, 10*time.Second)
	return reply, err
}
