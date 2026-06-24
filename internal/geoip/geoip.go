package geoip

import (
	"errors"
	"net"

	"github.com/oschwald/geoip2-golang" // to read .mmdb files
)

var (
	ErrIPNotFound = errors.New("ip not found in geolocation database")
	ErrInvalidIP  = errors.New("invalid ip address")
)

type Location struct {
	Country string
	Lat     float64
	Lon     float64
}

type Service struct {
	reader *geoip2.Reader
}

// open file to read
func NewService(dbPath string) (*Service, error) {
	reader, err := geoip2.Open(dbPath)
	if err != nil {
		return nil, err
	}
	return &Service{reader: reader}, nil
}

// closes file
func (s *Service) Close() error {
	return s.reader.Close()
}

func (s *Service) Lookup(ipStr string) (Location, error) {
	//convert to net.IP
	ip := net.ParseIP(ipStr)
	if ip == nil {
		// not a valid IP
		return Location{}, ErrInvalidIP
	}

	record, err := s.reader.City(ip)
	if err != nil {
		return Location{}, err
	}

	// the library doesn't return an error so I'm checking if no data was returned
	if record.Country.IsoCode == "" {
		return Location{}, ErrIPNotFound
	}

	return Location{
		Country: record.Country.IsoCode,
		Lat:     record.Location.Latitude,
		Lon:     record.Location.Longitude,
	}, nil
}
