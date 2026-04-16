package service;

import java.io.IOException;
import java.util.Map;

import common.ResponseCode;
import model.House;
import storage.HouseRepository;
import storage.SectionCounterRepository;

public class HouseService {
    private final HouseRepository houseRepository;
    private final Map<String, House> houses;
    private SectionCounterRepository sectionCounterRepository;

    public HouseService(HouseRepository houseRepository, SectionCounterRepository sectionCounterRepository) throws Exception {
        this.houseRepository = houseRepository;
        this.sectionCounterRepository = sectionCounterRepository;
        this.houses = houseRepository.loadHouses();
    }

    public synchronized ResponseCode createHouse(String houseName, String ownerId) throws Exception {
        if (houses.containsKey(houseName)) {
            return ResponseCode.NOK;
        }

        House newHouse = new House(houseName, ownerId);
        houses.put(houseName, newHouse);
        houseRepository.appendHouse(newHouse);
        sectionCounterRepository.initializeHouseCounters(houseName);

        return ResponseCode.OK;
    }

    public synchronized boolean houseExists(String houseName) {
        return houses.containsKey(houseName);
    }

    public synchronized House getHouse(String houseName) {
        return houses.get(houseName);
    }
}
